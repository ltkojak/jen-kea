"""
jen/services/kea_config_edit.py
───────────────────────────────
v5.11.0 — pure, in-memory mutation of a parsed Kea config dict.

Before 5.11.0 the subnet add / delete / edit operations each built a
Python script (jen/routes/subnets.py::_build_subnet_patch_script(), two
inline scripts, jen/services/kea6.py::build_subnet6_patch_script()),
base64'd it, and ran it over SSH as `sudo python3` on the Kea host. The
mutation logic and the `kea-dhcpX -t` validation were tangled together
inside a string, untestable except by asserting on the generated text.

5.11.0 splits them:
  * the mutation is here — pure functions, no I/O, they deepcopy their
    input so the caller's dict is never touched;
  * reading the file, running `-t`, and writing it back go through
    jen/services/kea_host.py, which prefers the fixed-function
    `jen-kea-helper` and falls back to the legacy `sudo python3` path.

The behavior is a verbatim port of what the old remote scripts did —
same option-data upsert (routers code 3, domain-name-servers code 6,
v6 dns-servers code 23, all `csv-format: true`), same "no change" and
"id exists" / "not found" outcomes.

v5.15.0 — the subnet iteration now goes through
jen/services/kea_config_view.py, so patch / delete / add reach subnets
nested inside `Dhcp4.shared-networks` too (before, a nested subnet was a
silent no-op on edit). Adds create/delete shared network and move-subnet.
"""

from __future__ import annotations

import contextlib
import contextvars
import copy
import ipaddress
import re

from jen.services import dhcp_options as _opts_catalog
from jen.services import kea_classes as _classes
from jen.services import kea_config_view as _view
from jen.services import kea_names as _keys


class _InPlace:
    """(Q286 JZ) One document its owner is building: the mutators change it where it is, and the subnet ids in it are kept here."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.ids = {}  # dhcp key -> {subnet id}, built at the first add


_IN_PLACE: contextvars.ContextVar = contextvars.ContextVar("kea_config_edit_in_place", default=None)


@contextlib.contextmanager
def editing_in_place(cfg):
    """(Q286 JZ) For a caller that OWNS `cfg` (an importer's private copy) and makes many changes to it: inside this block the subnet, class and
    option mutators change `cfg` itself and return it, where each of them otherwise returns a changed copy. A copy per subnet made an import of
    thousands of subnets quadratic. The document that results is the same one. Inside the block, subnets are added to `cfg` only by these mutators."""
    token = _IN_PLACE.set(_InPlace(cfg))
    try:
        yield cfg
    finally:
        _IN_PLACE.reset(token)


def _working_copy(cfg):
    held = _IN_PLACE.get()
    return cfg if held is not None and held.cfg is cfg else copy.deepcopy(cfg)


def _has_subnet_id(cfg, dhcp_key, subnet_key, subnet_id) -> bool:
    held = _IN_PLACE.get()
    if held is None or held.cfg is not cfg:
        return any(s.get("id") == subnet_id for s in _iter_subnets(cfg, dhcp_key, subnet_key))
    if dhcp_key not in held.ids:
        held.ids[dhcp_key] = {s.get("id") for s in _iter_subnets(cfg, dhcp_key, subnet_key)}
    return subnet_id in held.ids[dhcp_key]


def _note_subnet_id(cfg, dhcp_key, subnet_id) -> None:
    held = _IN_PLACE.get()
    if held is not None and held.cfg is cfg and dhcp_key in held.ids:
        held.ids[dhcp_key].add(subnet_id)


def _iter_subnets(cfg, dhcp_key, subnet_key):
    """Every subnet in `cfg[dhcp_key]` — top-level AND nested in
    shared-networks — as bare dicts (the caller mutates them in place)."""
    section = cfg.get(dhcp_key)
    iter_fn = _view.iter_subnet4 if subnet_key == "subnet4" else _view.iter_subnet6
    return [s for s, _sn in iter_fn(section)]


def _upsert_option(opts, name, code, space, data):
    """Set an existing option-data entry's `data` in place, or append a
    new csv-format entry. Matches the old remote scripts' behavior, plus
    (v5.18.0 / Q12) also matching an entry that carries only `code` (no
    `name`) — e.g. one Jen's own option editor wrote as a custom code
    that happens to coincide with routers/dns-servers — so it gets
    updated instead of duplicated. (Q291, RT) An entry of another option space is never the match (`_match_option_index`). Returns True when the config now differs (v5.69.0-beta.5, Q174:
    the caller used to say "changed" for every non-empty field, so an unchanged submit rewrote the file and restarted the daemon)."""
    idx = _match_option_index(opts, code, name, family="v6" if space == _opts_catalog.SPACE["v6"] else "v4")
    if idx >= 0:
        changed = opts[idx].get("data") != data
        opts[idx] = _opts_catalog.with_value(opts[idx], data)
        return changed
    opts.append({"name": name, "code": code, "space": space, "csv-format": True, "data": data})
    return True


def pool_range(text: str):
    """(Q282, T12) `(family, first, last)` of the addresses a pool string names - `a - b` or `a/len` - as integers of one family, or None for a string that is neither."""
    try:
        if "/" in text:
            net = ipaddress.ip_network("".join(text.split()), strict=False)  # Kea takes `a / len` too
            return (net.version, int(net.network_address), int(net.broadcast_address))
        low, dash, high = text.partition("-")
        if not dash:
            return None
        a, b = ipaddress.ip_address(low.strip()), ipaddress.ip_address(high.strip())
        return (a.version, int(a), int(b)) if a.version == b.version else None
    except ValueError:
        return None


def _set_if_different(s, key, value) -> bool:
    """`s[key] = value`, reporting whether that changed anything."""
    if s.get(key) == value:
        return False
    s[key] = value
    return True


def _set_lifetime(s, key, value) -> bool:
    """(Q282, T13) `s[key] = value` for `valid-lifetime` or `preferred-lifetime`, reporting whether that changed anything - and the bounds that were THE OLD VALUE move with it.

    `config-get` writes `min-<key>` and `max-<key>` into every subnet, each equal to the lifetime the subnet had (kea-dhcp4 and kea-dhcp6, 3.0.5, 3.2.1 and 3.3.4: lane S1's part H and this Q's real
    run), and `config-set` of a document whose lifetime alone changed is refused: `the value of (default) valid-lifetime (5000) is not between min-valid-lifetime (4000) and max-valid-lifetime
    (4000)`. So when BOTH bounds at this same object equal the value the lifetime had before the edit, they were Kea's own rendering of it and they follow it. A bound that is not exactly that
    (an operator's own range, one bound alone) is left for Kea to judge."""
    before = s.get(key)
    changed = _set_if_different(s, key, value)
    if changed and isinstance(before, int) and not isinstance(before, bool):
        low, high = f"min-{key}", f"max-{key}"
        if s.get(low) == before and s.get(high) == before:
            s[low] = s[high] = value
    return changed


def _set_pools(s, new_pool, extra_pools) -> bool:
    """Make the address pools of subnet `s` the ranges posted, `new_pool` first. Returns True when the list now differs.

    (Q291, E16) A pool is more than its range: Kea takes `option-data`, `client-classes`, `evaluate-additional-classes`, `pool-id`, `user-context` and
    others on it, and the page posts the range alone. Until 7.4.3 every save made the list again from the ranges and the rest was gone. A
    posted range the subnet has already, in any spelling (`dhcp_options.same_pool`), is that pool, left whole and in its place. With one posted range
    the subnet has not and one of its pools not posted, that pool's range was edited and it keeps the rest: where the posted one is the form's
    first field (the one a person edits), or stands where the pool does. Any other new range is a pool of its own; a pool not posted is removed."""
    posted = [new_pool, *(extra_pools or [])]
    before = s.get("pools") if isinstance(s.get("pools"), list) else []
    held = {}  # the place in `before` -> the place in `posted`
    for place, text in enumerate(posted):
        for at, pool in enumerate(before):
            if isinstance(pool, dict) and _opts_catalog.same_pool(pool.get("pool"), text):
                held[at] = place
                break
    new = [place for place in range(len(posted)) if place not in held.values()]
    gone = [at for at in range(len(before)) if at not in held]
    edited = {}
    if len(new) == 1 and len(gone) == 1 and new[0] in (0, gone[0]) and isinstance(before[gone[0]], dict):
        edited[gone[0]] = posted[new.pop()]
    after = [
        {**pool, "pool": edited[at]} if at in edited else pool
        for at, pool in enumerate(before)
        if at in held or at in edited
    ]
    for place in new:
        after.insert(place, {"pool": posted[place]})
    if after == before:
        return False
    s["pools"] = after
    return True


def patch_subnet4(cfg, subnet_id, new_pool, extra_pools, new_lifetime, new_renew, new_rebind, new_routers, new_dns):
    """Apply a subnet4 edit. Returns (new_cfg, changed). `changed` False
    means nothing in the config differs — the caller reports 'nochange'
    and does not push. All the value args are strings (or empty) exactly
    as the edit form delivers them."""
    cfg = copy.deepcopy(cfg)
    changed = False
    for s in _iter_subnets(cfg, "Dhcp4", "subnet4"):
        if s.get("id") != subnet_id:
            continue
        if new_pool:
            changed |= _set_pools(s, new_pool, extra_pools)
        if new_lifetime:
            changed |= _set_lifetime(s, "valid-lifetime", int(new_lifetime))
        if new_renew:
            changed |= _set_if_different(s, "renew-timer", int(new_renew))
        if new_rebind:
            changed |= _set_if_different(s, "rebind-timer", int(new_rebind))
        if new_routers or new_dns:
            opts = s.get("option-data", [])
            if new_routers:
                changed |= _upsert_option(opts, "routers", 3, "dhcp4", new_routers)
            if new_dns:
                changed |= _upsert_option(opts, "domain-name-servers", 6, "dhcp4", new_dns)
            s["option-data"] = opts
        break
    return cfg, changed


def patch_subnet6(cfg, subnet_id, new_pool, extra_pools, new_preferred, new_valid, new_renew, new_rebind, new_dns):
    """Apply a subnet6 edit. Returns (new_cfg, changed)."""
    cfg = copy.deepcopy(cfg)
    changed = False
    for s in _iter_subnets(cfg, "Dhcp6", "subnet6"):
        if s.get("id") != subnet_id:
            continue
        if new_pool:
            changed |= _set_pools(s, new_pool, extra_pools)
        if new_preferred:
            changed |= _set_lifetime(s, "preferred-lifetime", int(new_preferred))
        if new_valid:
            changed |= _set_lifetime(s, "valid-lifetime", int(new_valid))
        if new_renew:
            changed |= _set_if_different(s, "renew-timer", int(new_renew))
        if new_rebind:
            changed |= _set_if_different(s, "rebind-timer", int(new_rebind))
        if new_dns:
            opts = s.get("option-data", [])
            changed |= _upsert_option(opts, "dns-servers", 23, "dhcp6", new_dns)
            s["option-data"] = opts
        break
    return cfg, changed


#: (Q280) the two families a subnet or shared-network mutator works on: (the daemon's section, the key a subnet list is under)
_FAM4 = ("Dhcp4", "subnet4")
_FAM6 = ("Dhcp6", "subnet6")


class Code(str):
    """(Q286, KA) A mutator's code that also says what it made or would have made, for the change set. It is the plain string to everyone who compares it.
    `added`: the block an "ok" added. `wanted`: on "exists" / "idexists", the configuration with the object under that name or id replaced by the one asked for - equal to what a server
    already runs exactly when that server holds the very object asked for."""

    added = None
    wanted = None


def _code(text, **facts):
    code = Code(text)
    for name, value in facts.items():
        setattr(code, name, value)
    return code


def _wanted_subnet(cfg, fam, block, shared_network):
    """`cfg` with the subnet of `block`'s id replaced by `block` at the place asked for (the named shared network, or the top level), or None when that network is not there."""
    dhcp_key, subnet_key = fam
    cfg = copy.deepcopy(cfg)
    section = cfg.get(dhcp_key) or {}
    target = section
    if shared_network:
        target = next(
            (
                n
                for n in section.get("shared-networks") or []
                if isinstance(n, dict) and n.get("name") == shared_network
            ),
            None,
        )
        if target is None:
            return None
    for holder in (section, *(n for n in section.get("shared-networks") or [] if isinstance(n, dict))):
        subnets = holder.get(subnet_key)
        for i, subnet in enumerate(subnets if isinstance(subnets, list) else []):
            if subnet.get("id") == block.get("id"):
                if holder is target:
                    subnets[i] = copy.deepcopy(block)
                    return cfg
                del subnets[i]
                target.setdefault(subnet_key, []).append(copy.deepcopy(block))
                return cfg
    return None


def _add_subnet(cfg, fam, block, shared_network):
    dhcp_key, subnet_key = fam
    cfg = _working_copy(cfg)
    block = copy.deepcopy(
        block
    )  # the caller keeps its own object (Q174): editing it afterward must not edit the returned config
    new_id = block.get("id")
    section = cfg.setdefault(dhcp_key, {})
    if _has_subnet_id(cfg, dhcp_key, subnet_key, new_id):
        return cfg, _code("idexists", wanted=_wanted_subnet(cfg, fam, block, shared_network))
    if shared_network:
        for sn in section.get("shared-networks") or []:
            if isinstance(sn, dict) and sn.get("name") == shared_network:
                sn.setdefault(subnet_key, []).append(block)
                _note_subnet_id(cfg, dhcp_key, new_id)
                return cfg, _code("ok", added=copy.deepcopy(block))
        return cfg, "nonetwork"
    section.setdefault(subnet_key, []).append(block)
    _note_subnet_id(cfg, dhcp_key, new_id)
    return cfg, _code("ok", added=copy.deepcopy(block))


def add_subnet4(cfg, block, shared_network=None):
    """Append a new subnet4 block. Into the named shared network when
    `shared_network` is given (must already exist). Returns
    (new_cfg, "ok"|"idexists"|"nonetwork"). The new id must be unique
    across every subnet, top-level or nested."""
    return _add_subnet(cfg, _FAM4, block, shared_network)


def add_subnet6(cfg, block, shared_network=None):
    """(Q280) `add_subnet4` for kea-dhcp6: append a new subnet6 block to `Dhcp6`, or to the named shared network of `Dhcp6`. Same codes."""
    return _add_subnet(cfg, _FAM6, block, shared_network)


def add_hook_library(cfg, library: str):
    """(Q266) Append `{"library": library}` to `Dhcp4.hooks-libraries`. `library` is a bare file name (`libdhcp_lease_cmds.so`): Kea looks for
    it in its own hooks directory, and its configuration test refuses a name it does not find there (measured on kea-dhcp4 3.0.5), so Jen holds
    no path per distribution. Returns (new_cfg, "ok"|"present"|"badname"); "present" when an entry already loads a file of that name, from any
    directory. A change to the hook libraries is sent over the FILE path only (`kea_api_config._api_only_guard`)."""
    import os
    import re

    cfg = copy.deepcopy(cfg)
    if not isinstance(library, str) or not re.fullmatch(r"libdhcp_[a-z0-9_]{1,40}\.so", library):
        return cfg, "badname"
    d4 = cfg.setdefault("Dhcp4", {})
    libraries = d4.get("hooks-libraries")
    if not isinstance(libraries, list):
        libraries = []
        d4["hooks-libraries"] = libraries
    for entry in libraries:
        if isinstance(entry, dict) and os.path.basename(str(entry.get("library") or "")) == library:
            return cfg, "present"
    libraries.append({"library": library})
    return cfg, "ok"


def _delete_subnet(cfg, fam, subnet_id):
    dhcp_key, subnet_key = fam
    cfg = copy.deepcopy(cfg)
    section = cfg.get(dhcp_key)
    if not isinstance(section, dict):
        return cfg, "notfound"
    for container in (section, *(sn for sn in (section.get("shared-networks") or []) if isinstance(sn, dict))):
        subs = container.get(subnet_key)
        if not isinstance(subs, list):
            continue
        kept = [s for s in subs if s.get("id") != subnet_id]
        if len(kept) != len(subs):
            container[subnet_key] = kept
            return cfg, "ok"
    return cfg, "notfound"


def delete_subnet4(cfg, subnet_id):
    """Remove a subnet4 block by id, wherever it lives (top-level or
    inside a shared network). Returns (new_cfg, "ok"|"notfound")."""
    return _delete_subnet(cfg, _FAM4, subnet_id)


def delete_subnet6(cfg, subnet_id):
    """(Q280) `delete_subnet4` for kea-dhcp6. Same codes."""
    return _delete_subnet(cfg, _FAM6, subnet_id)


def _shared_networks_of(cfg, dhcp_key):
    section = cfg.get(dhcp_key)
    return (
        section.get("shared-networks")
        if isinstance(section, dict) and isinstance(section.get("shared-networks"), list)
        else None
    )


def _shared_networks4(cfg):
    return _shared_networks_of(cfg, "Dhcp4")


def _create_shared_network(cfg, fam, name, interface):
    dhcp_key, subnet_key = fam
    cfg = _working_copy(cfg)
    nets = cfg.setdefault(dhcp_key, {}).setdefault("shared-networks", [])
    block = {"name": name, subnet_key: []}
    if interface:
        block["interface"] = interface
    for i, existing in enumerate(nets):
        if isinstance(existing, dict) and existing.get("name") == name:
            wanted = copy.deepcopy(cfg)
            wanted[dhcp_key]["shared-networks"][i] = block
            return cfg, _code("exists", wanted=wanted)
    nets.append(block)
    return cfg, "ok"


def create_shared_network4(cfg, name, interface=None):
    """Add an empty shared network. Returns (new_cfg, "ok"|"exists")."""
    return _create_shared_network(cfg, _FAM4, name, interface)


def create_shared_network6(cfg, name, interface=None):
    """(Q280) `create_shared_network4` for kea-dhcp6: `{"name": name, "subnet6": []}` in `Dhcp6.shared-networks`. Same codes."""
    return _create_shared_network(cfg, _FAM6, name, interface)


def _delete_shared_network(cfg, fam, name):
    dhcp_key, subnet_key = fam
    cfg = copy.deepcopy(cfg)
    nets = _shared_networks_of(cfg, dhcp_key)
    if nets is None:
        return cfg, "notfound"
    for i, n in enumerate(nets):
        if isinstance(n, dict) and n.get("name") == name:
            if n.get(subnet_key):
                return cfg, "notempty"
            nets.pop(i)
            return cfg, "ok"
    return cfg, "notfound"


def delete_shared_network4(cfg, name):
    """Remove a shared network. Refuses when it still has subnets (moving
    them out is a separate step). Returns
    (new_cfg, "ok"|"notfound"|"notempty")."""
    return _delete_shared_network(cfg, _FAM4, name)


def delete_shared_network6(cfg, name):
    """(Q280) `delete_shared_network4` for kea-dhcp6. Same codes."""
    return _delete_shared_network(cfg, _FAM6, name)


def _move_subnet(cfg, fam, subnet_id, to_network):
    dhcp_key, subnet_key = fam
    cfg = copy.deepcopy(cfg)
    section = cfg.get(dhcp_key)
    if not isinstance(section, dict):
        return cfg, "notfound"
    target = to_network or None

    src = None  # (container_dict, index, current_network_name)
    for container, cur_name in (
        (section, None),
        *((sn, sn.get("name")) for sn in (section.get("shared-networks") or []) if isinstance(sn, dict)),
    ):
        subs = container.get(subnet_key)
        if not isinstance(subs, list):
            continue
        for idx, s in enumerate(subs):
            if s.get("id") == subnet_id:
                src = (container, idx, cur_name)
                break
        if src:
            break
    if src is None:
        return cfg, "notfound"
    container, idx, cur_name = src
    if target == cur_name:
        return cfg, "nochange"

    dest = None
    if target is not None:
        dest = next(
            (sn for sn in (section.get("shared-networks") or []) if isinstance(sn, dict) and sn.get("name") == target),
            None,
        )
        if dest is None:
            return cfg, "nonetwork"

    subnet = container[subnet_key].pop(idx)
    if target is None:
        section.setdefault(subnet_key, []).append(subnet)
    else:
        dest.setdefault(subnet_key, []).append(subnet)
    return cfg, "ok"


def move_subnet4(cfg, subnet_id, to_network):
    """Move a subnet between containers. `to_network` is a shared network
    name, or "" / None for top-level. The subnet dict is carried across
    byte-identical. Returns
    (new_cfg, "ok"|"notfound"|"nonetwork"|"nochange")."""
    return _move_subnet(cfg, _FAM4, subnet_id, to_network)


def move_subnet6(cfg, subnet_id, to_network):
    """(Q280) `move_subnet4` for kea-dhcp6. Same codes."""
    return _move_subnet(cfg, _FAM6, subnet_id, to_network)


#: (Q280) the keys of a `pd-pools` entry Jen edits; every key beside them is kept on an entry whose three identity keys are unchanged
PD_POOL_IDENTITY = ("prefix", "prefix-len", "delegated-len")
PD_POOL_EDITED = (*PD_POOL_IDENTITY, "excluded-prefix", "excluded-prefix-len")


def _pd_identity(entry):
    import ipaddress

    try:
        return (
            str(ipaddress.IPv6Address(str(entry.get("prefix")).strip())),
            int(entry.get("prefix-len")),
            int(entry.get("delegated-len")),
        )
    except (ValueError, TypeError, AttributeError):
        return None


def _same_address(left, right):
    """(Q281) True when two excluded-prefix values are one address (`2001:DB8:6000:0::` and `2001:db8:6000::`), or both absent."""
    import ipaddress

    if left in (None, "") and right in (None, ""):
        return True
    try:
        return ipaddress.IPv6Address(str(left).strip()) == ipaddress.IPv6Address(str(right).strip())
    except ValueError:
        return left == right


def set_pd_pools6(cfg, subnet_id, pd_pools, opened=None):
    """(Q280) Make the prefix-delegation pools of subnet6 `subnet_id` the list `pd_pools`, each `{"prefix", "prefix-len", "delegated-len"}` with an
    optional `excluded-prefix` and `excluded-prefix-len`. Returns (new_cfg, "ok"|"nochange"|"notfound"). An entry the subnet already has under the
    same prefix, prefix length and delegated length keeps every key Jen does not edit (`pool-id`, `option-data`, the class keys, `user-context`,
    `comment`); its excluded prefix becomes the one given, or goes when none is given. An empty list removes `pd-pools`. The prefix is compared as an
    address, so `2001:DB8::` and `2001:db8:0::` are one pool.

    (Q291, E16) `opened`: for each entry of `pd_pools`, the pool its row of the page was opened with, or None for a row that was added. A row whose
    prefix or length was edited is that pool with another prefix or length: it keeps the keys Jen does not edit, unless its old identity is posted too."""
    cfg = copy.deepcopy(cfg)
    for s in _iter_subnets(cfg, "Dhcp6", "subnet6"):
        if s.get("id") != subnet_id:
            continue
        before = s.get("pd-pools")
        kept = {}
        for old in before if isinstance(before, list) else []:
            if isinstance(old, dict) and _pd_identity(old) is not None:
                kept.setdefault(_pd_identity(old), old)
        after = []
        posted = {_pd_identity(new) for new in pd_pools or []}
        for row, new in enumerate(pd_pools or []):
            entry = {k: new[k] for k in PD_POOL_EDITED if new.get(k) not in (None, "")}
            old = kept.get(_pd_identity(new))
            was = _pd_identity(opened[row]) if opened and row < len(opened) else None
            if old is None and was is not None and was not in posted and was in kept:
                entry.update((k, v) for k, v in kept.pop(was).items() if k not in PD_POOL_EDITED)
            if old is not None:
                merged = {k: v for k, v in old.items() if k not in PD_POOL_EDITED}
                # the identity keys keep the spelling the file has, so an unchanged pool is an unchanged entry
                merged = {**{k: old[k] for k in PD_POOL_IDENTITY}, **merged}
                for k in ("excluded-prefix", "excluded-prefix-len"):
                    if k in entry:
                        merged[k] = entry[k]
                # (Q281) compared as an address: a respelled excluded prefix is the same pool (nochange), as the identity is
                if _same_address(merged.get("excluded-prefix"), old.get("excluded-prefix")) and merged.get(
                    "excluded-prefix-len"
                ) == old.get("excluded-prefix-len"):
                    merged = old
                entry = merged
            after.append(entry)
        if (before if isinstance(before, list) else []) == after:
            return cfg, "nochange"
        if after:
            s["pd-pools"] = after
        else:
            s.pop("pd-pools", None)
        return cfg, "ok"
    return cfg, "notfound"


# ── DHCP options hierarchy (v5.18.0 — Q12) ──────────────────────────────────


def _container_for_level(cfg, fam, level, key):
    """(container_dict, "ok") for `level`/`key`, or (None, "notfound").
    level ∈ {"global", "shared-network", "subnet", "pool", "class"}; key
    is None / a shared-network name / a subnet id / a
    (subnet_id, pool_str) pair / a class name. (Q281) `fam` is `_FAM4` or `_FAM6`."""
    dhcp_key, subnet_key = fam
    d = cfg.get(dhcp_key)
    if not isinstance(d, dict):
        return None, "notfound"
    subnet_by_id = _view.subnet4_by_id if subnet_key == "subnet4" else _view.subnet6_by_id
    if level == "global":
        return d, "ok"
    if level == "shared-network":
        for sn in d.get("shared-networks") or []:
            if isinstance(sn, dict) and sn.get("name") == key:
                return sn, "ok"
        return None, "notfound"
    if level == "subnet":
        found = subnet_by_id(d, key)
        return (found[0], "ok") if found else (None, "notfound")
    if level == "pool":
        subnet_id, pool_str = key
        found = subnet_by_id(d, subnet_id)
        if found is None:
            return None, "notfound"
        for p in found[0].get("pools") or []:
            # (Q291, B2-F2) by its range: the page posts a pool as Kea answers it, the file holds it as somebody wrote it
            if isinstance(p, dict) and _opts_catalog.same_pool(p.get("pool"), pool_str):
                return p, "ok"
        return None, "notfound"
    if level == "class":
        # v5.19.0 (Q13) — a client-class's own option-data.
        for c in d.get("client-classes") or []:
            if isinstance(c, dict) and c.get("name") == key:
                return c, "ok"
        return None, "notfound"
    return None, "notfound"


def _container_for_level4(cfg, level, key):
    """The IPv4 wrapper of `_container_for_level` (the name every IPv4 caller uses)."""
    return _container_for_level(cfg, _FAM4, level, key)


def _match_option_index(opts, code, name=None, family="v4", space=None, definitions=()):
    """Index of the option-data entry that is option `code` of option space `space` (left out: the family's own), else -1.

    (Q291, RT) An option entry is its SPACE and its code (`dhcp_options.is_option`), for both families: until 7.4.3 kea-dhcp4's match read the code
    alone, so setting DNS servers (6) wrote over sub-option 6 of `vendor-encapsulated-options-space` at that level, with success reported. A
    name-only entry's code is `dhcp_options.option_code`'s, the one answer to what a name means in its own space, with the configuration's
    `definitions` (`option-def` lists, a client class's own first). `name` finds only an entry of the space that has no code and whose name nobody
    knows; an entry with another code is another option, whatever its name."""
    family = "v6" if family == "v6" else "v4"
    own = _opts_catalog.SPACE[family]
    space = space or own
    for i, o in enumerate(opts):
        if _opts_catalog.is_option(o, code, family, space, *definitions):
            return i
    if name is not None:
        for i, o in enumerate(opts):
            if (
                isinstance(o, dict)
                and o.get("code") is None
                and o.get("name") == name
                and (o.get("space") or own) == space
                and not _opts_catalog.only_for(o)
                and _opts_catalog.option_code(name, family, space, *definitions) is None
            ):
                return i
    return -1


def _definitions_for(cfg, container, fam=_FAM4):
    """The `option-def` lists the names in `container` are read with: a client class's own, then the section's."""
    section = cfg.get(fam[0]) or {}
    return [container.get("option-def"), section.get("option-def")]


#: the keys of an option-data entry a page's value is written in; every other key of an entry is kept
OPTION_WRITTEN = ("name", "code", "space", "csv-format", "data")


def unseen_by_an_old_page(cfg, level, key, codes, family="v4") -> bool:
    """(Q291, E14, A5-2, A5-6) Does the level hold an entry of one of `codes` that is for the clients of named classes, or is in another option space?
    A page drawn before 7.4.4 showed such an entry as if it were the option for everyone (Edit Subnet in its field, the Options page in a row whose
    buttons post the code alone), so what its post means cannot be told: a set of it, an edit and a delete alike."""
    fam = _FAM6 if family == "v6" else _FAM4
    container, status = _container_for_level(cfg, fam, level, key)
    if status != "ok":
        return False
    own = _opts_catalog.SPACE["v6" if family == "v6" else "v4"]
    definitions = _definitions_for(cfg, container, fam)
    for o in container.get("option-data") or []:
        if not isinstance(o, dict):
            continue
        space, code = o.get("space") or own, o.get("code")
        if code is None:
            code = _opts_catalog.option_code(o.get("name"), family, space, *definitions)
        if code in codes and (space != own or _opts_catalog.only_for(o)):
            return True
    return False


def set_option4(cfg, level, key, code, name, data, csv_format=True):
    """Create or update an option-data entry at `level`/`key`. New/updated
    entries always carry `name`, `code`, `space: "dhcp4"` from the
    caller — never trust an existing entry's own name/code pairing.
    (Q291, E16) Every other key of an entry that is there is kept (`always-send`,
    `never-send`, `user-context`), as `set_option6` keeps it.
    Returns (new_cfg, "ok"|"notfound"|"managed") — "managed" for codes 3
    (routers) / 6 (domain-name-servers) at subnet level, which the Edit
    Subnet form owns."""
    cfg = _working_copy(cfg)
    if level == "subnet" and code in _opts_catalog.MANAGED_AT_SUBNET:
        return cfg, "managed"
    container, status = _container_for_level4(cfg, level, key)
    if status != "ok":
        return cfg, "notfound"
    opts = container.setdefault("option-data", [])
    idx = _match_option_index(opts, code, name, definitions=_definitions_for(cfg, container))
    entry = {"name": name, "code": code, "space": "dhcp4", "csv-format": bool(csv_format), "data": data}
    # (Q288, LM) options 43 and 150 are written as bytes where the configuration has no definition that reads them as text
    entry = _opts_catalog.kea_form(entry, (cfg.get("Dhcp4") or {}).get("option-def"))
    if idx >= 0:
        # what was written is `entry`'s own keys: `kea_form` may leave the name out, and then the old one goes too
        opts[idx] = {**entry, **{k: v for k, v in opts[idx].items() if k not in OPTION_WRITTEN}}
    else:
        opts.append(entry)
    if code == 43 and entry.get("csv-format") is False:
        _opts_catalog.add_definition43(cfg["Dhcp4"])
    return cfg, "ok"


def remove_option4(cfg, level, key, code, space=None):
    """Remove an option-data entry by code. (Q291, RT) `space`: the option space of an entry
    that is not in `dhcp4` (a sub-option's row on the page); left out, only option `code` of
    `dhcp4` is removed. (Q291, B2-F13) Codes 3 and 6 of a subnet too: the Edit Subnet form
    sets them and has no way to take one out. Returns (new_cfg, "ok"|"notfound")."""
    cfg = copy.deepcopy(cfg)
    container, status = _container_for_level4(cfg, level, key)
    if status != "ok":
        return cfg, "notfound"
    opts = container.get("option-data")
    if not isinstance(opts, list):
        return cfg, "notfound"
    idx = _match_option_index(opts, code, space=space, definitions=_definitions_for(cfg, container))
    if idx < 0:
        return cfg, "notfound"
    opts.pop(idx)
    return cfg, "ok"


def set_option6(cfg, level, key, code, name, data, csv_format=True):
    """(Q281) `set_option4` for kea-dhcp6: create or update the option-data entry of space `dhcp6` at `level`/`key` of `Dhcp6`.
    A new entry is `{name, code, space, csv-format, data}`; an entry that is already there keeps every other key it has
    (`always-send`, `never-send`, `user-context`) and only these five are written; one with `client-classes` is not that entry (Q291, E13). An entry in another
    option space, and any entry that is not a dict, is never matched and is kept as it was. Returns
    (new_cfg, "ok"|"notfound"|"managed"): "managed" for code 23 (dns-servers) at subnet level, the Edit page's field."""
    cfg = _working_copy(cfg)
    if level == "subnet" and code in _opts_catalog.MANAGED_AT_SUBNET6:
        return cfg, "managed"
    container, status = _container_for_level(cfg, _FAM6, level, key)
    if status != "ok":
        return cfg, "notfound"
    opts = container.setdefault("option-data", [])
    idx = _match_option_index(opts, code, name, "v6", definitions=_definitions_for(cfg, container, _FAM6))
    written = {"name": name, "code": code, "space": "dhcp6", "csv-format": bool(csv_format), "data": data}
    if not name:
        # (Q281, FACTS A4) a custom code is written with no name: Kea drops the name of an option it has no definition for
        del written["name"]
    if idx >= 0:
        opts[idx].update(written)
    else:
        opts.append(written)
    return cfg, "ok"


def remove_option6(cfg, level, key, code):
    """(Q281) `remove_option4` for kea-dhcp6: remove the dhcp6-space entry with this code, code 23 of a subnet too. Returns (new_cfg, "ok"|"notfound")."""
    cfg = copy.deepcopy(cfg)
    container, status = _container_for_level(cfg, _FAM6, level, key)
    if status != "ok":
        return cfg, "notfound"
    opts = container.get("option-data")
    if not isinstance(opts, list):
        return cfg, "notfound"
    idx = _match_option_index(opts, code, family="v6", definitions=_definitions_for(cfg, container, _FAM6))
    if idx < 0:
        return cfg, "notfound"
    opts.pop(idx)
    return cfg, "ok"


# ── Client classes (v5.19.0 — Q13) ──────────────────────────────────────────


def _classes_of(cfg, fam=_FAM4):
    return cfg.setdefault(fam[0], {}).setdefault("client-classes", [])


def _find_class(classes, name):
    return next((i for i, c in enumerate(classes) if isinstance(c, dict) and c.get("name") == name), None)


def _family_name(fam):
    return "v6" if fam == _FAM6 else "v4"


def _upsert_class(cfg, fam, class_dict, position=None, new=False):
    cfg = _working_copy(cfg)
    class_dict = copy.deepcopy(class_dict)  # not aliased into the returned config (Q174)
    classes = _classes_of(cfg, fam)
    name = class_dict.get("name")
    idx = _find_class(classes, name)
    if idx is not None and new:
        wanted = copy.deepcopy(cfg)
        _classes_of(wanted, fam)[idx] = class_dict
        return cfg, _code("exists", wanted=wanted)
    if idx is not None:
        classes[idx] = class_dict
    elif position is not None and 0 <= position <= len(classes):
        classes.insert(position, class_dict)
    else:
        classes.append(class_dict)
    return cfg, "ok"


def upsert_class4(cfg, class_dict, position=None, new=False):
    """Insert a new class, or replace an existing one (matched by
    `class_dict["name"]`) in place. `position` only applies to a NEW
    class — an update keeps its current position; reordering is
    reorder_class4's job. Returns (new_cfg, "ok"). (Q291, B2-F3) `new`:
    the class is asked for as a new one, and one of that name is
    "exists": nothing is replaced."""
    return _upsert_class(cfg, _FAM4, class_dict, position, new)


def upsert_class6(cfg, class_dict, position=None, new=False):
    """(Q281) `upsert_class4` for `Dhcp6.client-classes`."""
    return _upsert_class(cfg, _FAM6, class_dict, position, new)


def _delete_class(cfg, fam, name):
    cfg = copy.deepcopy(cfg)
    family = _family_name(fam)
    if _classes.is_builtin(name, family):
        return cfg, "builtin"
    section = cfg.get(fam[0])
    classes = section.get("client-classes") if isinstance(section, dict) else None
    if not isinstance(classes, list):
        return cfg, "notfound"
    idx = _find_class(classes, name)
    if idx is None:
        return cfg, "notfound"
    if _classes.references(section, name, family):
        return cfg, "referenced"
    classes.pop(idx)
    return cfg, "ok"


def delete_class4(cfg, name):
    """Returns (new_cfg, "ok"|"notfound"|"referenced"|"builtin"). Refuses
    a built-in class outright, and any class still referenced by a
    subnet/pool/shared-network attachment or another class's member()."""
    return _delete_class(cfg, _FAM4, name)


def delete_class6(cfg, name):
    """(Q281) `delete_class4` for kea-dhcp6: a subnet, an address pool, a prefix-delegation pool, a shared network or another class's member() that still names it is "referenced"."""
    return _delete_class(cfg, _FAM6, name)


def _reorder_class(cfg, fam, name, direction):
    cfg = copy.deepcopy(cfg)
    section = cfg.get(fam[0])
    classes = section.get("client-classes") if isinstance(section, dict) else None
    if not isinstance(classes, list):
        return cfg, "notfound"
    idx = _find_class(classes, name)
    if idx is None:
        return cfg, "notfound"
    new_idx = idx - 1 if direction == "up" else idx + 1
    if new_idx < 0 or new_idx >= len(classes):
        return cfg, "boundary"
    classes[idx], classes[new_idx] = classes[new_idx], classes[idx]
    return cfg, "ok"


def reorder_class4(cfg, name, direction):
    """direction ∈ {"up", "down"}. Returns
    (new_cfg, "ok"|"notfound"|"boundary") — evaluation order is list
    order, so this swaps the class with its neighbor; "boundary" when
    there's no neighbor that way."""
    return _reorder_class(cfg, _FAM4, name, direction)


def reorder_class6(cfg, name, direction):
    """(Q281) `reorder_class4` for `Dhcp6.client-classes`."""
    return _reorder_class(cfg, _FAM6, name, direction)


def _write_attachment(container, name, mode, attach):
    """(Q281; Q291, B2-F1: IPv4 too) The one write of an attachment. It reads the list under either spelling (3.0.5 and 3.2.1 still accept the old keys,
    3.3.4 refuses them), writes it under the new key, in the key's own place when it has one, and drops the old key of THIS container: a container with
    both is refused by Kea. Every Kea Jen supports takes the new keys at all levels, in a file that has the old ones elsewhere too. Until 7.4.3 the IPv4
    half wrote over the older single `client-class`, so attaching a second class took the first one's clients away."""
    if mode == "guard":
        key, lst = _keys.GUARD, _classes.guard_classes(container)
    else:
        key, lst = _keys.ADDITIONAL, _classes.additional_classes(container)
    if attach:
        if name not in lst:
            lst.append(name)
    else:
        lst = [c for c in lst if c != name]
    if lst:
        _keys.put(container, key, lst)
    else:
        _keys.drop(container, key)
    return "ok"


def _attach_class(cfg, fam, name, scope_level, scope_key, mode, attach):
    cfg = _working_copy(cfg)
    section = cfg.get(fam[0])
    if not isinstance(section, dict):
        return cfg, "notfound"
    container, status = _container_for_level(cfg, fam, scope_level, scope_key)
    if status != "ok":
        return cfg, "notfound"
    if fam == _FAM6:
        # Kea accepts a class that is attached and not defined without a word (FACTS B5): attaching one is refused here
        defined = {c.get("name") for c in section.get("client-classes") or [] if isinstance(c, dict)}
        if attach and name not in defined:
            return cfg, "noclass"
    return cfg, _write_attachment(container, name, mode, attach)


def attach_class4(cfg, name, scope_level, scope_key, mode="guard", attach=True):
    """Attach/detach `name` as a guard ("must match one of these to be
    selected") or an additional class ("also evaluated for this scope
    after selection") on a subnet, pool, or shared network. Returns
    (new_cfg, "ok"|"notfound"). (Q291, B2-F1) Reads both spellings and
    writes the newer one (`_write_attachment`)."""
    return _attach_class(cfg, _FAM4, name, scope_level, scope_key, mode, attach)


def attach_class6(cfg, name, scope_level, scope_key, mode="guard", attach=True):
    """(Q281) `attach_class4` for kea-dhcp6: `scope_level` is "subnet", "pool" (an address pool; key `(subnet id, pool string)`) or "shared-network". A
    prefix-delegation pool is never a scope here: its attachment is kept as it is. Returns (new_cfg, "ok"|"notfound"|"noclass"); "noclass" is an attach of a name the
    document does not define (a detach of one is allowed: it cleans up a dead name). The key written is always the new spelling."""
    return _attach_class(cfg, _FAM6, name, scope_level, scope_key, mode, attach)


def attach_class_pd_pool6(cfg, name, subnet_id, pd_pool, mode="guard", attach=True):
    """(Q285) `attach_class6` for ONE prefix-delegation pool of subnet6 `subnet_id`: `pd_pool` is `(prefix, prefix length, delegated length)`, the prefix compared
    as an address the way `set_pd_pools6` compares it. Beside `attach_class6` because that one never takes a prefix-delegation pool as a scope (the pages keep such an
    attachment as it is); the importers are the caller, for a `pool6` of a dhcpd6.conf that holds a `prefix6` and an `allow members of`. Same codes and the same
    write as `attach_class6`: "ok", "notfound" (no such subnet or no such pool in it), "noclass" (an attach of a name the document does not define)."""
    cfg = _working_copy(cfg)
    section = cfg.get("Dhcp6")
    if not isinstance(section, dict):
        return cfg, "notfound"
    try:
        wanted = _pd_identity({"prefix": pd_pool[0], "prefix-len": pd_pool[1], "delegated-len": pd_pool[2]})
    except (TypeError, IndexError):
        wanted = None
    if wanted is None:
        return cfg, "notfound"
    for subnet in _iter_subnets(cfg, "Dhcp6", "subnet6"):
        if subnet.get("id") != subnet_id:
            continue
        for entry in subnet.get("pd-pools") or []:
            if isinstance(entry, dict) and _pd_identity(entry) == wanted:
                defined = {c.get("name") for c in section.get("client-classes") or [] if isinstance(c, dict)}
                if attach and name not in defined:
                    return cfg, "noclass"
                return cfg, _write_attachment(entry, name, mode, attach)
        return cfg, "notfound"
    return cfg, "notfound"


# ── DDNS naming (v5.23.0 — Q19) ──────────────────────────────────────────────

# Dhcp4.dhcp-ddns's own fields (whether Kea talks to D2 at all, and how).
_DDNS_BLOCK_KEYS = frozenset({"enable-updates", "server-ip", "server-port", "ncr-protocol", "ncr-format"})

# Top-level Dhcp4 naming knobs — how a hostname gets built/sent, not
# whether D2 is contacted. Global-only for now (Q12's per-level model
# could extend these to subnet level later — out of scope here).
DDNS_NAMING_KEYS = frozenset(
    {
        "ddns-send-updates",
        "ddns-override-no-update",
        "ddns-override-client-update",
        "ddns-replace-client-name",
        "ddns-generated-prefix",
        "ddns-qualifying-suffix",
        "ddns-update-on-renew",
        _keys.CONFLICT_MODE,
        "hostname-char-set",
        "hostname-char-replacement",
    }
)

#: (Q282, C4) the code `set_ddns4` / `set_ddns6` answer when `enable-updates` is to be turned on over a file whose `dhcp-ddns` block holds `max-queue-size` 0
QUEUE_SIZE_ZERO = "queue-size-zero"


def _holds_queue_size_zero(daemon: dict) -> bool:
    """(Q282, C4) True when the daemon's `dhcp-ddns` block holds `max-queue-size` as the whole number 0 (not `false`: a bool is no number in Kea's file)."""
    block = daemon.get("dhcp-ddns") if isinstance(daemon, dict) else None
    size = block.get("max-queue-size") if isinstance(block, dict) else None
    return isinstance(size, int) and not isinstance(size, bool) and size == 0


def _set_ddns(cfg, fam, values: dict):
    """(Q281) `set_ddns4` for either family: `fam` is `_FAM4` or `_FAM6`, and the block written is `<Dhcp4|Dhcp6>.dhcp-ddns` plus that daemon's own global naming knobs.
    `values` carries whichever of _DDNS_BLOCK_KEYS / DDNS_NAMING_KEYS the
    Naming form submitted - a key simply absent from `values` is left
    untouched rather than cleared, since the form always submits every
    field it renders and a missing key only ever means "this caller isn't
    touching that knob," never "clear it." Always succeeds - there's no
    managed/notfound case here, unlike the option/class editors - but
    returns the (cfg, "ok") shape those use, for a consistent call site
    in the route."""
    cfg = copy.deepcopy(cfg)
    values = copy.deepcopy(values)  # not aliased into the returned config (Q174)
    daemon = cfg.setdefault(fam[0], {})
    if values.get("enable-updates") is True and _holds_queue_size_zero(daemon):
        # (Q282, C4) turning updates on over a `max-queue-size` of 0 stops the daemon: `-t` accepts the file, and the daemon does not start ("NameChangeSender: queue size must be
        # greater than zero": records `C6-on-queue-0` and `C4-on-queue-0` of `pass/q282/s1/out/<version>/`, 3.0.5, 3.2.1 and 3.3.4). The code aborts the change set before any server is written.
        return copy.deepcopy(cfg), QUEUE_SIZE_ZERO
    # only the five keys the form offers are ever written: `max-queue-size` (0 passes `-t` and the daemon then does not start), `sender-ip`, `sender-port` and the
    # `ddns-ttl*` keys (Kea wraps an out-of-range one silently) are kept as the file has them and never written from here (FACTS C4 rows 1, 2, 6)
    block_values = {k: v for k, v in values.items() if k in _DDNS_BLOCK_KEYS}
    if block_values:
        daemon.setdefault("dhcp-ddns", {}).update(block_values)
    for k in DDNS_NAMING_KEYS:
        if k == _keys.CONFLICT_MODE and k in values:
            # (Q281, FACTS C3; Q291, B2-F10: IPv4 too) never beside its older name: Kea refuses a file that holds both, or runs the older one
            _keys.put(daemon, k, values[k])
        elif k in values:
            daemon[k] = values[k]
    return cfg, "ok"


def set_ddns4(cfg, values: dict):
    """Write the `Dhcp4.dhcp-ddns` block plus the global naming knobs (`_set_ddns`)."""
    return _set_ddns(cfg, _FAM4, values)


def set_ddns6(cfg, values: dict):
    """(Q281) Write the `Dhcp6.dhcp-ddns` block plus the global naming knobs (`_set_ddns`); the same keys as IPv4."""
    return _set_ddns(cfg, _FAM6, values)


# ── Direct control sockets (v5.29.0, Q29) ────────────────────────────────────

_DAEMON_KEY = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6", "d2": "DhcpDdns"}
_API_SOCKET_TYPES = ("http", "https")


def _control_sockets(section: dict) -> list | None:
    """The daemon's `control-sockets` LIST, converting the singular
    pre-2.7.2 `control-socket` map into a one-element list in place if
    that's what the config has (Kea 2.7.2+ accepts the list form, and the
    unix entry it held is kept verbatim). None when the shape is
    something this code doesn't understand — e.g. a Control Agent's
    `control-sockets`, which is a MAP keyed by service, not a list."""
    sockets = _keys.get(section, _keys.SOCKETS, [])
    if not isinstance(sockets, list):
        return None
    _keys.put(section, _keys.SOCKETS, sockets)
    return sockets


#: the keys of an http/https control socket Jen's form decides; the TLS ones go with a socket that becomes plain http
_SOCKET_WRITTEN = (
    "socket-type",
    "socket-address",
    "socket-port",
    "authentication",
    "trust-anchor",
    "cert-file",
    "key-file",
    "cert-required",
)


def _with_api_user(held, wanted: dict) -> dict:
    """(Q291, E16) A control socket's `authentication` with the ONE user the form posts (`wanted`, what `build_control_socket` makes): that user gets the
    posted password wherever the list has them, and is added where it has not. Every other user, `directory`, `realm` and notes are kept: a second
    program that talks to Kea with a user of its own still can. The user's `password-file` goes with the password it held."""
    if not isinstance(held, dict) or held.get("type", wanted["type"]) != wanted["type"]:
        return wanted
    ours = wanted["clients"][0]
    clients, placed = [], False
    for client in held.get("clients") or []:
        if not isinstance(client, dict) or client.get("user") != ours["user"]:
            clients.append(client)
        elif not placed:  # the same user twice is two passwords Kea takes: the earlier one ends
            clients.append({**{k: v for k, v in client.items() if k != "password-file"}, **ours})
            placed = True
    return {**wanted, **held, "type": wanted["type"], "clients": clients if placed else [*clients, ours]}


def _holds_a_nameless_user(auth) -> bool:
    """(Q291, B2-F5) Has this `authentication` a client whose name is in a file (`user-file`, or `password-file` alone, which Kea reads as `user:password`)?
    The configuration does not say whose it is, and Kea lets the same name in with either of two passwords (measured on 3.0.5)."""
    clients = auth.get("clients") if isinstance(auth, dict) else None
    return any(isinstance(c, dict) and not isinstance(c.get("user"), str) for c in clients or [])


def set_control_socket(cfg: dict, service: str, socket: dict):
    """Add or replace the daemon's http/https API socket — `socket` is
    what kea_authoring.build_control_socket() returns. The unix entry is
    never touched (kea-shell and some hooks use it). A daemon has at most
    one API socket, so an existing http/https entry is replaced in place
    rather than appended beside. Returns (cfg, code): "ok", "nochange"
    (identical entry already there), or "unsupported" (no `Dhcp4`/
    `Dhcp6`/`DhcpDdns` block for `service`, or a `control-sockets` that
    isn't the daemon list form). (Q291, E16) The entry replaced keeps the keys
    the form has no field for (`http-headers`, `user-context`: every key not in
    `_SOCKET_WRITTEN`) and the socket's API users beside the posted one
    (`_with_api_user`). "userfile" (B2-F5): the list of users would change
    beside one whose name is in a file; it may be the posted user, whose old
    password would go on working, so nothing is changed. The route asks this
    function for the code BEFORE it issues a certificate (B2-F4)."""
    cfg = copy.deepcopy(cfg)
    socket = copy.deepcopy(socket)  # not aliased into the returned config (Q174)
    key = _DAEMON_KEY.get(service)
    section = cfg.get(key) if key else None
    if not isinstance(section, dict):
        return cfg, "unsupported"
    sockets = _control_sockets(section)
    if sockets is None:
        return cfg, "unsupported"
    if sum(1 for s in sockets if _is_api_socket(s)) > 1:
        return (
            cfg,
            "multiple",
        )  # AB1 (Q186): Jen manages ONE API socket; a config with more is not flattened, it is refused (the caller says so before anything is written)
    for i, existing in enumerate(sockets):
        if _is_api_socket(existing):
            socket = {**socket, **{k: v for k, v in existing.items() if k not in _SOCKET_WRITTEN}}
            held = existing.get("authentication")
            socket["authentication"] = _with_api_user(held, socket["authentication"])
            if existing == socket:
                return cfg, "nochange"
            if _holds_a_nameless_user(held) and socket["authentication"].get("clients") != held.get("clients"):
                return cfg, "userfile"
            sockets[i] = socket
            return cfg, "ok"
    sockets.append(socket)
    return cfg, "ok"


def _is_api_socket(entry) -> bool:
    return isinstance(entry, dict) and entry.get("socket-type") in _API_SOCKET_TYPES


def _daemon_section(cfg: dict, service: str):
    key = _DAEMON_KEY.get(service)
    section = cfg.get(key) if key else None
    return section if isinstance(section, dict) else None


def control_sockets(cfg: dict, service: str) -> list:
    """AB1 (Q186): a deep copy of the daemon's `control-sockets` - EVERY entry, in order - as the snapshot a multi-step route restores whole. The pre-2.7.2 singular `control-socket`
    map reads as a one-element list; a daemon with no block, no sockets, or a shape this code does not understand (a Control Agent's map) reads as `[]`. Never changes `cfg`."""
    section = _daemon_section(cfg, service)
    if section is None:
        return []
    sockets = _keys.get(section, _keys.SOCKETS)
    return copy.deepcopy(sockets) if isinstance(sockets, list) else []


def restore_control_sockets(cfg: dict, service: str, snapshot: list):
    """AB1 (Q186): the ONLY compensation (exact up to what a list cannot say: an empty list and an absent key are both "no sockets", and a singular `control-socket` map comes back in the
    list form Kea 2.7.2+ reads; the TLS files `install_tls` put on the host are not part of a snapshot of the config) for a change to a daemon's control sockets - the list becomes `snapshot` exactly (entries, order, every field), whatever the failed step
    left there: a socket added, replaced or removed, one entry or several. An empty snapshot is a daemon with no sockets: the key is dropped. Returns (cfg, code): "ok", "nochange" (the
    daemon already has exactly that list) or "unsupported" (no daemon block, or a `control-sockets` that is not the list form)."""
    cfg = copy.deepcopy(cfg)
    section = _daemon_section(cfg, service)
    if section is None or not isinstance(snapshot, list) or not all(isinstance(s, dict) for s in snapshot):
        return (
            cfg,
            "unsupported",
        )  # (Q187, AC6) a snapshot that is not a list of entries is not one this function writes
    older = _keys.older_held(section, _keys.SOCKETS)
    if (older and _keys.SOCKETS in section) or not isinstance(_keys.get(section, _keys.SOCKETS, []), list):
        return (
            cfg,
            "unsupported",
        )  # both spellings at once, or a singular that is not a map: not a shape this code restores (a hand edit; said, never guessed at)
    if control_sockets(cfg, service) == snapshot and not older:
        return cfg, "nochange"
    wanted = copy.deepcopy(snapshot)
    if wanted:
        _keys.put(section, _keys.SOCKETS, wanted)
    else:
        _keys.drop(section, _keys.SOCKETS)
    return cfg, "ok"


def describe_socket(entry) -> str:
    """AB2 (Q186): the words that name a control socket in a flash, an audit row or a log line - `<type> <address>:<port>` (a unix socket: `unix <path>`). Authentication and TLS
    fields are NEVER printed: a Basic client's password is in the entry, and the entry must never reach text (LEAK-001)."""
    if not isinstance(entry, dict):
        return "an unreadable socket entry"

    def plain(value) -> str:
        """Only a string or an integer is printed (Q187, AC6): a dict, a list or a boolean in a field the entry should carry as text is '?', never its repr (which could be anything)."""
        if isinstance(value, bool) or not isinstance(value, str | int):
            return "?"
        text = "".join(ch if ch.isprintable() else "?" for ch in str(value))[
            :64
        ]  # one short printable line, whatever the file held
        return text or "?"

    kind = (
        plain(entry["socket-type"]) if "socket-type" in entry else "unix"
    )  # Kea's default: a type-less entry is a unix socket
    if kind == "unix":
        return f"unix {plain(entry.get('socket-name'))}"
    address = plain(entry.get("socket-address"))
    host = f"[{address}]" if ":" in address else address
    return f"{kind} {host}:{plain(entry.get('socket-port'))}"


def uses_singular_socket(cfg: dict, service: str) -> bool:
    """Does the daemon still carry the pre-2.7.2 singular `control-socket` map (and no list)? A change that touches its sockets rewrites it in the list form (Q187, AC6); the route says so."""
    section = _daemon_section(cfg, service)
    return _keys.older_held(section, _keys.SOCKETS) and _keys.SOCKETS not in section


def remove_control_socket(cfg: dict, service: str, address: str | None = None, port: int | None = None):
    """Drop the daemon's http/https API socket (the "switch back to the
    Control Agent" path), keeping the unix entry and the list form.
    AB1 (Q186): ONLY the entry named is removed. With `address` and `port` (the route reads them from the entry it snapshotted) it is the http/https entry with that address and
    port, and any other entry stays; without them it is the daemon's one API socket, and a config with more than one is "multiple" - never flattened.
    Returns (cfg, code): "ok", "nochange" (there wasn't one), "multiple", or
    "unsupported" as set_control_socket."""
    cfg = copy.deepcopy(cfg)
    section = _daemon_section(cfg, service)
    if section is None:
        return cfg, "unsupported"
    if not _keys.held(section, _keys.SOCKETS):
        return cfg, "nochange"
    sockets = _control_sockets(
        section
    )  # (Q187, AC6) reads - and converts, in place - the singular map the snapshot already reads
    if sockets is None:
        return cfg, "unsupported"
    api = [s for s in sockets if _is_api_socket(s)]
    if address is None and port is None:
        if len(api) > 1:
            return cfg, "multiple"
        named = api
    else:
        named = [s for s in api if s.get("socket-address") == address and s.get("socket-port") == port]
    if not named:
        return cfg, "nochange"
    kept = [s for s in sockets if not any(s is n for n in named)]
    _keys.put(section, _keys.SOCKETS, kept)
    return cfg, "ok"


# ── Investigation logging (v5.68.0-beta.3, Q138) ──────────────────────────────
#
# What Trace and Explain can read out of Kea's log depends on its level (measured on Kea 3.0.3, 3.2.0 and 3.3.1 by
# tests/kea_compat/test_log_levels.py): at DEBUG with debuglevel 55 the packet dump and the class assignments are there. A
# production DHCP server should not sit at that level, so Jen turns it on for a bounded time and puts it back itself. The
# change is recorded IN the config - a `user-context` on the logger entry, `{"jen-investigation": {"until": …, "restore":
# …}}` - so a Jen restart, a different Jen, or a person with a text editor can all see what is on and what undoes it, and the
# sweep (jen/services/investigation_logging.py) needs no database to know. Only the `kea-dhcp4` logger entry is ever touched
# (its `output-options` exactly as they were); an entry that did not exist is created WITH an output (Q284: a named logger with none is silent) and removed again.

INVESTIGATION_KEY = "jen-investigation"
INVESTIGATION_LOGGER = "kea-dhcp4"  # the IPv4 name; `investigation_logger(service)` is the one to ask for either
INVESTIGATION_SEVERITY = "DEBUG"
INVESTIGATION_DEBUGLEVEL = 55

# Q283 (D20): every function of this section takes `service` ("dhcp4" by default, so every caller written before kea-dhcp6 is byte for byte
# what it was). The logger is named for the daemon (measured, pass/q283/m6/FACTS.md F1, F2: one entry named `kea-dhcp6` governs every
# sub-logger of kea-dhcp6 and the marker round-trips on it, F9; a `kea-dhcp4` entry in a Dhcp6 file does nothing, F4).
_SERVICE_SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}
_SERVICE_LOGGER = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6"}


def investigation_logger(service: str = "dhcp4") -> str:
    """The name of the logger entry investigation logging puts at DEBUG 55: `kea-dhcp4` or `kea-dhcp6`."""
    return _SERVICE_LOGGER[service]


def _loggers(cfg: dict, service: str, create: bool):
    """(the daemon's section, its `loggers` list) - or (None, None) when the config has no `Dhcp4` (`Dhcp6`) block or `loggers` is not a list.
    With `create`, a missing `loggers` becomes an empty list."""
    section = cfg.get(_SERVICE_SECTION[service])
    if not isinstance(section, dict):
        return None, None
    loggers = section.get("loggers")
    if loggers is None:
        if not create:
            return section, []
        loggers = section["loggers"] = []
    return (section, loggers) if isinstance(loggers, list) else (None, None)


def _dhcp4_loggers(cfg: dict, create: bool):
    """The IPv4 spelling of `_loggers`, kept for the callers that name no service."""
    return _loggers(cfg, "dhcp4", create)


def _logger_entry(loggers: list, service: str = "dhcp4"):
    name = _SERVICE_LOGGER[service]
    return next((x for x in loggers if isinstance(x, dict) and x.get("name") == name), None)


#: Q284 (FN): the output of a logger entry Jen CREATES. Kea sends a logger that is named and has no `output-options` nowhere: a file with no `kea-dhcp4` (`kea-dhcp6`)
#: entry had its lines on the daemon's standard error (the journal, under the packaged unit), and the bare `{"name", "severity", "debuglevel"}` entry Jen wrote until
#: Q284 took every line of the daemon away for the length of the session, warnings and errors too. This is the destination Kea itself uses for a daemon with no
#: logger entry, measured on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (tests/vectors/investigation_output.json holds what was read): with it the INFO
#: lines the daemon wrote before the session still arrive where they did, in the form they had, and DEBUG arrives beside them.
INVESTIGATION_DEFAULT_OUTPUT = {"output": "stderr"}


def _created_output(loggers: list, service: str = "dhcp4") -> tuple[str, list]:
    """(key, value) of the output the entry Jen creates carries (Q284, FN): the `output-options` of the daemon's first logger of another name that has any (`kea-dhcp4.leases`
    beside no `kea-dhcp4`: the operator already said where this daemon's lines go), read under either spelling and always written as `output-options`; with no such logger, Kea's own default
    destination, `INVESTIGATION_DEFAULT_OUTPUT`. Never asked for an entry that exists: its outputs are the operator's and are not touched."""
    prefix = _SERVICE_LOGGER[service] + "."
    for other in loggers:
        if isinstance(other, dict) and isinstance(other.get("name"), str) and other["name"].startswith(prefix):
            options = _keys.get(other, _keys.OUTPUTS)
            if isinstance(options, list) and options:
                return _keys.OUTPUTS, copy.deepcopy(options)
    return _keys.OUTPUTS, [dict(INVESTIGATION_DEFAULT_OUTPUT)]


def investigation_marker(cfg: dict, service: str = "dhcp4") -> dict | None:
    """The `jen-investigation` marker on the kea-dhcp4 (kea-dhcp6) logger - `{"until": iso, "restore": {…}}` - or None."""
    _section, loggers = _loggers(cfg, service, create=False)
    entry = _logger_entry(loggers or [], service)
    marker = (entry.get("user-context") or {}).get(INVESTIGATION_KEY) if isinstance(entry, dict) else None
    return marker if isinstance(marker, dict) else None


def set_investigation_logging(cfg: dict, until_iso: str, service: str = "dhcp4"):
    """Put the kea-dhcp4 (kea-dhcp6) logger at DEBUG, debuglevel 55, until `until_iso` (UTC ISO 8601), recording what to put back.
    Returns (cfg, code): "ok", or "unsupported" (no `Dhcp4` block, or `loggers`/`user-context` is not the shape Kea
    documents). Idempotent: when the marker is already there only `until` moves (the ORIGINAL restore is kept, so extending
    never makes DEBUG the thing to "restore" to), and the `output-options` of an entry that EXISTS are never touched. An entry Jen creates is given an output
    (`_created_output`, Q284): the restore removes the whole entry again, so the file comes back byte for byte."""
    cfg = copy.deepcopy(cfg)
    if validate_investigation_marker(cfg, service):
        # a marker that cannot be read is never overwritten with the logger's CURRENT (DEBUG) values
        return cfg, "marker-invalid"
    section, loggers = _loggers(cfg, service, create=True)
    if section is None:
        return cfg, "unsupported"
    entry = _logger_entry(loggers, service)
    created = entry is None
    if created:
        entry = {"name": investigation_logger(service)}
        output_key, outputs = _created_output(loggers, service)
        entry[output_key] = (
            outputs  # (Q284, FN) a named logger with no output is silent: the entry Jen makes says where its lines go
        )
        loggers.append(entry)
    context = entry.get("user-context", {})
    if not isinstance(context, dict):
        return cfg, "unsupported"
    marker = context.get(INVESTIGATION_KEY)
    if isinstance(marker, dict):
        # a marker is already there: its ORIGINAL restore object is kept. If it has been damaged there is nothing trustworthy to keep,
        # and re-recording the logger's CURRENT (DEBUG) values as "what to restore" would make DEBUG the thing to put back - refuse
        if restore_problem(marker.get("restore")):
            return cfg, "marker-invalid"
        restore = marker["restore"]
    elif created:
        restore = {"created": True}
    else:
        restore = {
            "severity": entry.get("severity", "absent"),
            "debuglevel": entry.get("debuglevel", "absent"),
        }
    entry["severity"] = INVESTIGATION_SEVERITY
    entry["debuglevel"] = INVESTIGATION_DEBUGLEVEL
    context[INVESTIGATION_KEY] = {"until": until_iso, "restore": restore}
    entry["user-context"] = context
    return cfg, "ok"


def _parse_until(text):
    from datetime import datetime, timezone

    try:
        when = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


_RESTORE_KEYS = ("severity", "debuglevel")


def restore_problem(restore, service: str = "dhcp4") -> str:
    """ "" when a marker's `restore` object says, unambiguously, how to put the logger back - else a short reason. Valid is exactly
    one of: `{"created": true}` (Jen created the entry; remove it), or an object carrying BOTH `severity` and `debuglevel`, each either
    the literal "absent" (the key was not there; remove it) or a real value (a non-empty string severity, an integer debuglevel).
    The check is the same for both daemons (`service` is accepted so every function of the section reads alike). Anything else - no `restore`, not an object, a missing key, a `created` that is not `true` - is a marker that has lost the very
    thing it exists to carry, and must not be read as proof that the keys never existed (v5.68.0-beta.13, Q148)."""
    if not isinstance(restore, dict):
        return "its restore object is missing or is not an object"
    if "created" in restore:
        return "" if restore["created"] is True and len(restore) == 1 else "its `created` marker is malformed"
    for key in _RESTORE_KEYS:
        if key not in restore:
            return f"its restore object has no `{key}`"
        value = restore[key]
        if value == "absent":
            continue
        if key == "severity" and not (isinstance(value, str) and value.strip()):
            return "its restored `severity` is not a value"
        if key == "debuglevel" and (isinstance(value, bool) or not isinstance(value, int)):
            return "its restored `debuglevel` is not a value"
    return ""


def validate_investigation_marker(cfg: dict, service: str = "dhcp4") -> str:
    """ "" when the kea-dhcp4 logger carries no `jen-investigation` marker, or one whose `restore` object says unambiguously how to put the
    logger back; else a short reason (v5.68.0-beta.14, Q149). It answers ONE question - can the way back be trusted - and is separate from
    "is it due": the restore step, the full scan and the turn-on all ask it first, so a damaged marker is found the minute a scan reads it, not
    at its deadline. A marker that is not an object at all (a string, a list) is damaged too: `investigation_marker` cannot see it, and a
    turn-on over it would record the logger's current DEBUG values as what to restore."""
    _section, loggers = _loggers(cfg, service, create=False)
    entry = _logger_entry(loggers or [], service)
    context = entry.get("user-context") if isinstance(entry, dict) else None
    if not isinstance(context, dict) or INVESTIGATION_KEY not in context:
        return ""
    marker = context[INVESTIGATION_KEY]
    if not isinstance(marker, dict):
        return "the marker is not an object"
    return restore_problem(marker.get("restore"))


def clear_investigation_logging(cfg: dict, now=None, service: str = "dhcp4"):
    """Put the kea-dhcp4 logger back as `set_investigation_logging` found it. With `now` (a timezone-aware datetime) it does
    so only when the marker's `until` has passed - the sweep's rule; an unreadable `until` counts as passed. With `now=None`
    it restores unconditionally (the button). Returns (cfg, code): "ok" (restored), "nochange" (nothing marked, or not yet
    due), "marker-invalid" (the marker's restore object cannot be trusted: NOTHING is changed - the logger and the marker are left
    exactly as they were, because a damaged marker used to read as "these keys never existed" and delete the logger's severity and
    debuglevel together with it). An entry Jen created is removed again; one that existed gets exactly its old severity and
    debuglevel back (a key that was absent is removed), and its `output-options` and any other `user-context` keys are left alone."""
    cfg = copy.deepcopy(cfg)
    if validate_investigation_marker(cfg, service):
        # whatever the deadline: a damaged marker is reported when it is seen, not when it is due (Q149)
        return cfg, "marker-invalid"
    _section, loggers = _loggers(cfg, service, create=False)
    entry = _logger_entry(loggers or [], service)
    context = entry.get("user-context") if isinstance(entry, dict) else None
    marker = context.get(INVESTIGATION_KEY) if isinstance(context, dict) else None
    if not isinstance(marker, dict):
        return cfg, "nochange"
    if now is not None:
        due = _parse_until(marker.get("until"))
        if due is not None and due > now:
            return cfg, "nochange"
    restore = marker["restore"]
    if restore.get("created"):
        loggers.remove(entry)
        if not loggers and _section is not None:
            # Neither daemon takes `"loggers": []`: `kea-dhcp4 -t` and `kea-dhcp6 -t` both exit 1 on it (measured on 3.0.5, 3.2.1 and 3.3.4,
            # pass/q283/h/measure_loggers.sh; m6 FACTS F6). The list Jen made for the entry goes with the entry, as helper build 24's
            # `_restore_logger` does it (tests/vectors/investigation_restore.json holds the two identical). Until Q283 the kea-dhcp4 restore
            # left the empty list, and a file that had no `loggers` key before the session could not be put back.
            _section.pop("loggers", None)
        return cfg, "ok"
    for key in ("severity", "debuglevel"):
        old = restore.get(key, "absent")
        if old == "absent":
            entry.pop(key, None)
        else:
            entry[key] = old
    del context[INVESTIGATION_KEY]
    if not context:
        del entry["user-context"]
    return cfg, "ok"


# ── Where Kea writes its log (Q249) ───────────────────────────────────────────────────────────────────────────────────
#
# Measured on kea-dhcp4 3.0.5: `config-set` changes the logger's output live and Kea creates the file itself (its own account, mode 0640); with no `pattern` key the lines
# start with the date and time Jen's parser needs. The Settings -> Kea -> Kea logging card offers three shapes of the `kea-dhcp4` logger's `output-options` and nothing else
# of the entry is ever touched here. What the daemon answers on `config-get` carries its defaults written out (`"flush": true`, `"pattern": ""`), so a comparison is made on
# the normalized option, never on the dict as given.

#: what the package ships: the journal, with the short pattern
LOGGER_OUTPUT_JOURNAL = {"output": "stdout", "pattern": "%-5p %m\n"}
#: the file Jen reads, with Kea's own rotation (no logrotate file is shipped)
LOGGER_OUTPUT_FILE_DEFAULT = {"output": "/var/log/kea/kea-dhcp4.log", "flush": True, "maxsize": 10485760, "maxver": 4}
LOGGER_OUTPUT_CHOICES = ("journal", "file", "both")
_LOGGER_FILE_KEYS = {"output", "flush", "maxsize", "maxver", "pattern"}


def _normal_option(option):
    """One `output-options` entry without the defaults Kea writes out (`flush: true`, an empty `pattern`); None when it is not an object."""
    if not isinstance(option, dict):
        return None
    out = dict(option)
    if out.get("flush") is True:
        del out["flush"]
    if out.get("pattern") == "":
        del out["pattern"]
    return out


def _is_journal_option(option) -> bool:
    return _normal_option(option) == LOGGER_OUTPUT_JOURNAL


def _is_file_option(option) -> bool:
    """A file output this card can describe: a path, Kea's rotation numbers when present, no pattern of its own."""
    normal = _normal_option(option)
    if normal is None or not isinstance(normal.get("output"), str) or not normal["output"].startswith("/"):
        return False
    if set(normal) - _LOGGER_FILE_KEYS or "pattern" in normal or "flush" in normal:
        return False
    return all(
        key not in normal or (isinstance(normal[key], int) and not isinstance(normal[key], bool))
        for key in ("maxsize", "maxver")
    )


def logger_output_options(choice: str, path: str, maxsize: int, maxver: int) -> list:
    """Exactly what a choice stores as the `kea-dhcp4` logger's `output-options`."""
    file_option = {"output": path, "flush": True, "maxsize": maxsize, "maxver": maxver}
    if choice == "journal":
        return [dict(LOGGER_OUTPUT_JOURNAL)]
    if choice == "file":
        return [file_option]
    return [dict(LOGGER_OUTPUT_JOURNAL), file_option]


def describe_logger_output(cfg) -> dict:
    """Where the `kea-dhcp4` logger of `cfg` (a whole `{"Dhcp4": ...}` config) writes: `{"present", "options", "choice", "file", "maxsize", "maxver"}`.
    `present` is whether the config has that logger entry; `options` its `output-options` as given (a list, [] when there is none); `choice` is `journal`, `file` or `both`
    when the options are what that choice stores (Kea's written-out defaults aside), `none` when the entry or its options are absent (Kea then logs to stdout) and `custom`
    for anything else; `file`, `maxsize` and `maxver` describe the file output of a `file` or `both` choice (None otherwise, or when Kea did not say)."""
    _section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    entry = _logger_entry(loggers or [])
    out = {"present": entry is not None, "options": [], "choice": "none", "file": None, "maxsize": None, "maxver": None}
    options = _keys.get(entry, _keys.OUTPUTS)
    if options is None or options == []:
        return out
    if not isinstance(options, list):
        out["options"], out["choice"] = [options], "custom"
        return out
    out["options"] = copy.deepcopy(options)
    file_option = None
    if len(options) == 1 and _is_journal_option(options[0]):
        out["choice"] = "journal"
    elif len(options) == 1 and _is_file_option(options[0]):
        out["choice"], file_option = "file", options[0]
    elif len(options) == 2 and _is_journal_option(options[0]) and _is_file_option(options[1]):
        out["choice"], file_option = "both", options[1]
    else:
        out["choice"] = "custom"
    if file_option is not None:
        out.update(file=file_option["output"], maxsize=file_option.get("maxsize"), maxver=file_option.get("maxver"))
    return out


def _output_name(option) -> str:
    """One output as a short printable word: the `output` string only, never anything else of the entry."""
    value = option.get("output") if isinstance(option, dict) else None
    if not isinstance(value, str) or not value:
        return "?"
    return "".join(ch if ch.isprintable() else "?" for ch in value)[:120]


def logger_output_words(described: dict) -> str:
    """`describe_logger_output`'s answer in words, for the card, the flash and the audit row: only the outputs' names are printed."""
    names = [_output_name(o) for o in described.get("options") or []]
    files = [n for n in names if n.startswith("/")]
    rest = [n for n in names if not n.startswith("/")]
    if not names or (not files and all(n == "stdout" for n in rest)):
        return "the system journal (stdout)"
    if len(files) == 1 and not rest:
        return f"the file {files[0]}"
    if len(files) == 1 and all(n == "stdout" for n in rest):
        return f"the system journal and the file {files[0]}"
    if not files and all(n == "syslog" for n in rest):
        return "syslog"
    return ", ".join(names)


def _carries_marker(entry) -> bool:
    context = entry.get("user-context") if isinstance(entry, dict) else None
    return isinstance(context, dict) and INVESTIGATION_KEY in context


def logger_marker_present(cfg) -> bool:
    """Does the `kea-dhcp4` logger of `cfg` carry a `jen-investigation` marker, readable or damaged?"""
    _section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    return _carries_marker(_logger_entry(loggers or []))


def logger_severity_words(cfg) -> str:
    """The `kea-dhcp4` logger's severity as the config says it, for a read-only line: `INFO`, `DEBUG (debuglevel 55)`, or that it is not set."""
    _section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    entry = _logger_entry(loggers or [])
    severity = entry.get("severity") if entry is not None else None
    if not isinstance(severity, str) or not severity.strip():
        return "not set (Kea's default is INFO)"
    text = "".join(ch if ch.isprintable() else "?" for ch in severity.strip())[:20]
    level = entry.get("debuglevel")
    if text.upper() == "DEBUG" and isinstance(level, int) and not isinstance(level, bool):
        return f"{text} (debuglevel {level})"
    return text


#: severities at which Kea writes no line for a command it receives (COMMAND_RECEIVED is INFO): a change of output cannot be proven by asking the daemon something.
#: NONE (Q251) is Kea's own word for a logger that writes nothing at all.
LOGGER_SEVERITIES_ABOVE_INFO = ("WARN", "ERROR", "FATAL", "NONE")


def logger_severity_above_info(cfg) -> str:
    """`WARN`, `ERROR`, `FATAL` or `NONE` when the `kea-dhcp4` logger of `cfg` is set to one of them (compared without case), else "" - absent, INFO, DEBUG and anything else."""
    _section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    entry = _logger_entry(loggers or [])
    severity = entry.get("severity") if entry is not None else None
    text = severity.strip().upper() if isinstance(severity, str) else ""
    return text if text in LOGGER_SEVERITIES_ABOVE_INFO else ""


#: the lines Jen can ask the running kea-dhcp4 to write, in the order they are asked for. Kea writes the first with its `commands` logger and the second with its
#: `dhcp4` logger (measured on kea-dhcp4 3.0.5 and 3.2.1, Q252); nothing in Jen holds those names or matches a logger entry against them (Q255)
LOGGER_PROOF_ASKS = ("command", "config-test")


def logger_proof_asks(cfg) -> tuple:
    """The lines Jen asks the running kea-dhcp4 to write to prove a change of its log output (Q255), each one of `LOGGER_PROOF_ASKS`, in the order they are asked for.
    Read from the `kea-dhcp4` logger's SEVERITY and from nothing else:

    - INFO, DEBUG or none: `("command", "config-test")` - an unknown command, which Kea records at INFO, and a configuration test Kea refuses, which it records at ERROR;
    - WARN or ERROR: `("config-test",)` - the command's line is not written at those severities;
    - FATAL or NONE: `()` - no command makes Kea write a line.

    Jen holds no model of Kea's other logger entries (Q253 matched two full names; Kea also honors `commands` and `dhcp4`, and an entry with no outputs diverts nothing:
    BN1 to BN3 of the pass on v7.2.2). An entry of its own may send or filter one line or both; every line that can be written at this severity is asked for, and
    either one arriving in the file is the proof."""
    severity = logger_severity_above_info(cfg)
    if severity == "":
        return LOGGER_PROOF_ASKS
    if severity in ("WARN", "ERROR"):
        return ("config-test",)
    return ()


def logger_has_other_entries(cfg) -> bool:
    """Does the configuration hold a logger entry besides `kea-dhcp4` (Q255)? Any entry, whatever its name and whatever it holds: Jen does not model what such an
    entry does. An entry that is not an object, and one with no name, count too (Kea decides what they are, not Jen)."""
    _section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    return any(not isinstance(x, dict) or x.get("name") != INVESTIGATION_LOGGER for x in loggers or [])


def logger_output_snapshot(cfg) -> dict:
    """What `restore_logger_output` needs to put the `kea-dhcp4` logger's output back exactly: whether the config had a `loggers` list at all, whether the entry was there,
    and its `output-options` (None when it had none)."""
    section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    entry = _logger_entry(loggers or [])
    return {
        "loggers": isinstance(section, dict) and "loggers" in section,
        "entry": entry is not None,
        "options": copy.deepcopy(_keys.get(entry, _keys.OUTPUTS)),
    }


def set_logger_output(cfg: dict, choice: str, path: str, maxsize: int, maxver: int):
    """Make the `kea-dhcp4` logger write to the journal, a file, or both (`LOGGER_OUTPUT_CHOICES`). Returns (cfg, code): "ok", "nochange" (it already writes exactly
    that - and a config with no logger, or a logger with no output, already logs to stdout, so `journal` there is "nochange"), "unsupported" (no `Dhcp4`, `loggers` is not a
    list, or a choice this function does not know), "investigation" (the logger carries a `jen-investigation` marker, readable or damaged: the restore of a session that
    created the entry removes the whole entry, and the new output with it). Only `output-options` is touched; the entry is created - as
    `{"name": "kea-dhcp4", "output-options": [...], "severity": "INFO", "debuglevel": 0}` - only when the config has none."""
    cfg = copy.deepcopy(cfg)
    if choice not in LOGGER_OUTPUT_CHOICES or not isinstance(cfg, dict):
        return cfg, "unsupported"
    section, loggers = _dhcp4_loggers(cfg, create=False)
    if section is None:
        return cfg, "unsupported"
    entry = _logger_entry(loggers)
    if _carries_marker(entry):
        return cfg, "investigation"
    wanted = logger_output_options(choice, path, maxsize, maxver)
    current = _keys.get(entry, _keys.OUTPUTS)
    if current is None or current == []:
        if choice == "journal":
            return cfg, "nochange"
    elif isinstance(current, list) and [_normal_option(o) for o in current] == [_normal_option(o) for o in wanted]:
        return cfg, "nochange"
    if entry is None:
        _section, loggers = _dhcp4_loggers(cfg, create=True)
        loggers.append({"name": INVESTIGATION_LOGGER, _keys.OUTPUTS: wanted, "severity": "INFO", "debuglevel": 0})
    else:
        _keys.put(entry, _keys.OUTPUTS, wanted)
    return cfg, "ok"


def restore_logger_output(cfg: dict, snapshot: dict):
    """Put the `kea-dhcp4` logger's output back as `logger_output_snapshot` found it: the old `output-options`, the key removed when there was none, the entry removed when
    this change created it. Returns (cfg, code): "ok", "nochange", "unsupported", "investigation" - as `set_logger_output`."""
    cfg = copy.deepcopy(cfg)
    section, loggers = _dhcp4_loggers(cfg if isinstance(cfg, dict) else {}, create=False)
    if section is None:
        return cfg, "unsupported"
    entry = _logger_entry(loggers)
    if _carries_marker(entry):
        return cfg, "investigation"
    if logger_output_snapshot(cfg) == snapshot:
        return cfg, "nochange"
    if not snapshot.get("entry"):
        if entry is not None:
            loggers.remove(entry)
        if not loggers and not snapshot.get("loggers", True):
            section.pop("loggers", None)  # the change created the list too
        return cfg, "ok"
    if entry is None:
        return cfg, "unsupported"
    if snapshot.get("options") is None:
        _keys.drop(entry, _keys.OUTPUTS)
    else:
        _keys.put(entry, _keys.OUTPUTS, copy.deepcopy(snapshot["options"]))
    return cfg, "ok"


# ── (Q268) reservations in the configuration file ─────────────────────────────────────────────────────────────────────────────────────────
# Kea reads reservations from its configuration file on every install: `Dhcp4.reservations` (its global ones, "subnet 0" to Jen) and each
# subnet's own list. They are written here and applied by `kea_changeset.apply_change`, ONE change set per thing a person did, however many
# reservations it carries (KEASTORE-016): a `config-set` reloads Kea's lease file and answers no DHCP packet while it runs (measured:
# `docs/ARCHITECTURE.md` section 3.18), so five hundred imported rows are one of them and not five hundred.

RESERVATION_IDENTIFIERS = ("hw-address", "duid", "circuit-id", "client-id", "flex-id")


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def identifier_bytes(value: object) -> str | None:
    """THE one reading of a reservation identifier (Q270, BS9): its bytes as hex in capitals, the way KEA reads one, or None for a value Kea would not read. Taken from what the daemon
    answered (kea-dhcp4 3.0.5, 3.2.1 and 3.3.4: `kea-dhcp4 -t` and `config-get`, the pass on v7.3.0-beta.5, readers D and F): text in single quotes is its UTF-8 bytes; a `0x` prefix and case are
    ignored; WITH a separator (`:` or a space) each group is one byte and a one-digit group gets a leading zero (`1:2:3:4:5:6` runs as `01:02:03:04:05:06`, `1:2:3` as `01:02:03`); WITHOUT a
    separator an odd count of digits gets ONE leading zero (`abc` runs as `0ABC`, `aabbccddeef` as `0a:ab:bc:cd:de:ef`). The record differs from the brief on ONE point: `-` is NOT a separator
    (`aa-bb-cc-dd-ee-02` is refused by `kea-dhcp4 -t`: "invalid host identifier value"), so a value with a dash is no identifier and is only ever equal to itself. A group of more than two digits
    or an empty group is not read either."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].encode("utf-8").hex().upper() or None
    if text[:2] in ("0x", "0X"):
        text = text[2:]
    if ":" in text or " " in text:
        groups = re.split(r"[: ]", text)
        if any(not 1 <= len(g) <= 2 or not set(g) <= _HEX_DIGITS for g in groups):
            return None
        return "".join(g.zfill(2) for g in groups).upper()
    if not text or not set(text) <= _HEX_DIGITS:
        return None
    return text.zfill(len(text) + len(text) % 2).upper()


def reservation_identifier_hex(value) -> str | None:
    """An identifier as Jen reads one out of a reservation, as hex in capitals: `identifier_bytes` (the way Kea reads it). (Q270) One spelling Kea
    refuses is still read, with the same bytes it always was, because a PERSON may type it into a file or a form and Jen has always accepted it:
    an unquoted value with a dash (`aa-bb-cc-dd-ee-ff`), its dashes, colons and spaces dropped and an even count of digits left. None for anything
    else. `kea_store.host_set._hex_of` is this function (`tests/vectors/reservation_identifiers.json` holds the readings)."""
    found = identifier_bytes(value)
    if found is not None or not isinstance(value, str):
        return found
    text = value.strip()
    if "-" not in text or text[:1] == "'":
        return None
    if text[:2] in ("0x", "0X"):
        text = text[2:]
    text = text.replace(":", "").replace("-", "").replace(" ", "")
    if not text or len(text) % 2:
        return None
    try:
        return bytes.fromhex(text).hex().upper()
    except ValueError:
        return None


def _reservation_holder4(cfg, subnet_id):
    """The dict whose `reservations` list is subnet `subnet_id`'s: `Dhcp4` itself for 0, else the subnet, in a shared network or not. None
    when this configuration has no such subnet."""
    section = cfg.get("Dhcp4") if isinstance(cfg, dict) else None
    if not isinstance(section, dict):
        return None
    if subnet_id == 0:
        return section
    for subnet in _iter_subnets(cfg, "Dhcp4", "subnet4"):
        if subnet.get("id") == subnet_id:
            return subnet
    return None


def _is_reservation_of(reservation, id_name, identifier_hex) -> bool:
    return (
        isinstance(reservation, dict)
        and id_name in reservation
        and reservation_identifier_hex(reservation.get(id_name)) == str(identifier_hex).upper()
    )


def _identities(reservation) -> list:
    """(Q286 JZ) Every `(identifier name, hex)` a reservation carries: what `_is_reservation_of` matches."""
    if not isinstance(reservation, dict):
        return []
    return [(n, reservation_identifier_hex(reservation.get(n))) for n in RESERVATION_IDENTIFIERS if n in reservation]


def _holders(cfg, dhcp_key, subnet_key) -> dict:
    """(Q286 JZ) `{subnet id: the dict whose reservations list it is}`, the first of an id as the walk finds it; 0 is the section itself."""
    section = cfg.get(dhcp_key) if isinstance(cfg, dict) else None
    if not isinstance(section, dict):
        return {}
    found = {0: section}
    for subnet in _iter_subnets(cfg, dhcp_key, subnet_key):
        found.setdefault(subnet.get("id"), subnet)
    return found


def _reservation_identity(reservation):
    for name in RESERVATION_IDENTIFIERS:
        if isinstance(reservation, dict) and name in reservation:
            return name, reservation_identifier_hex(reservation.get(name))
    return None, None


def add_reservations4(cfg, items):
    """Add reservations to the configuration file. `items` is a list of `(subnet_id, reservation)`, each reservation as Kea writes one
    in a subnet (no `subnet-id` of its own). Returns (cfg, code): "ok"; "nosubnet" when a subnet is not in this configuration;
    "exists" when the file already reserves that client or that address in that subnet; "invalid" for a reservation with no identifier
    Kea knows. Any code but "ok" leaves the configuration as it was: a change set never adds a part of what was asked.

    (Q270) The address half of "exists" is Kea's own rule, read from the configuration being changed: where it says
    `ip-reservations-unique: false` a second CLIENT may be reserved an address another client has, and is added. A second reservation of
    one client in one subnet is refused whatever the switch says, as Kea refuses it."""
    cfg = copy.deepcopy(cfg)
    section = cfg.get("Dhcp4") if isinstance(cfg, dict) else None
    addresses_are_unique = not (isinstance(section, dict) and section.get("ip-reservations-unique") is False)
    holders = _holders(cfg, "Dhcp4", "subnet4")
    seen: dict = {}  # subnet id -> (identities, addresses) its list holds
    for subnet_id, reservation in items:
        holder = holders.get(subnet_id)
        if holder is None:
            return cfg, "nosubnet"
        id_name, hexed = _reservation_identity(reservation)
        if id_name is None or hexed is None:
            return cfg, "invalid"
        existing = holder.get("reservations")
        if not isinstance(existing, list):
            existing = []
            holder["reservations"] = existing
        address = reservation.get("ip-address")
        if subnet_id not in seen:
            seen[subnet_id] = (
                {i for held in existing for i in _identities(held)},
                {held.get("ip-address") for held in existing if isinstance(held, dict) and held.get("ip-address")},
            )
        clients, taken = seen[subnet_id]
        if (id_name, hexed.upper()) in clients or (addresses_are_unique and address and address in taken):
            return cfg, "exists"
        added = copy.deepcopy(reservation)
        added.pop("subnet-id", None)
        existing.append(added)
        clients.update(_identities(added))
        if added.get("ip-address"):
            taken.add(added["ip-address"])
    return cfg, "ok"


def replace_reservation4(cfg, subnet_id, id_name, identifier_hex, new):
    """Put `new` in the place of the reservation of one client in one subnet (`id_name` is one of RESERVATION_IDENTIFIERS,
    `identifier_hex` its identifier as hex). Returns (cfg, code): "ok", "nochange", or "notfound" when this configuration does not hold
    it. (Q291, B2-F8) `new` may be a function: it is given the reservation as THIS configuration holds it and answers the new one."""
    cfg = copy.deepcopy(cfg)
    holder = _reservation_holder4(cfg, subnet_id)
    existing = holder.get("reservations") if holder is not None else None
    if not isinstance(existing, list):
        return cfg, "notfound"
    for index, held in enumerate(existing):
        if _is_reservation_of(held, id_name, identifier_hex):
            replacement = new(copy.deepcopy(held)) if callable(new) else copy.deepcopy(new)
            replacement.pop("subnet-id", None)
            if replacement == held:
                return cfg, "nochange"
            existing[index] = replacement
            return cfg, "ok"
    return cfg, "notfound"


def delete_reservations4(cfg, targets):
    """Remove reservations from the configuration file. `targets` is a list of `(subnet_id, id_name, identifier_hex)`. Returns
    (cfg, code): "ok" when at least one was there and is gone, "notfound" when this configuration held none of them. A list left empty
    stays as an empty list: Kea reads `"reservations": []` as none."""
    cfg = copy.deepcopy(cfg)
    removed = 0
    for subnet_id, id_name, identifier_hex in targets:
        holder = _reservation_holder4(cfg, subnet_id)
        existing = holder.get("reservations") if holder is not None else None
        if not isinstance(existing, list):
            continue
        kept = [held for held in existing if not _is_reservation_of(held, id_name, identifier_hex)]
        removed += len(existing) - len(kept)
        existing[:] = kept
    return cfg, ("ok" if removed else "notfound")


# ── (Q277) IPv6 reservations in kea-dhcp6's configuration file ────────────────────────────────────────────────────────────────────────────
# The twins of the three functions above for `Dhcp6`: its global `reservations` (subnet 0) and each `subnet6`'s own list. A reservation
# there has `ip-addresses` (a list) and `prefixes` (a list of "address/length") where an IPv4 one has `ip-address`.


def _reservation_holder6(cfg, subnet_id):
    """The dict whose `reservations` list is IPv6 subnet `subnet_id`'s: `Dhcp6` itself for 0, else the subnet, in a shared network or
    not. None when this configuration has no such subnet."""
    section = cfg.get("Dhcp6") if isinstance(cfg, dict) else None
    if not isinstance(section, dict):
        return None
    if subnet_id == 0:
        return section
    for subnet in _iter_subnets(cfg, "Dhcp6", "subnet6"):
        if subnet.get("id") == subnet_id:
            return subnet
    return None


def _reserved6(reservation) -> set:
    """Every address and prefix a reservation holds, each in its canonical spelling (text that is no address is kept as it is)."""
    import ipaddress

    out = set()
    if not isinstance(reservation, dict):
        return out
    for address in reservation.get("ip-addresses") or []:
        try:
            # (Q279) Python keeps a zone ("fe80::1%eth0") in the address and in str(); a zone names no reservation, so the set holds the address alone
            out.add(str(ipaddress.IPv6Address(str(address).strip().partition("%")[0])))
        except ValueError:
            out.add(str(address))
    for prefix in reservation.get("prefixes") or []:
        address, slash, length = str(prefix).strip().partition("/")
        try:
            out.add(f"{ipaddress.IPv6Address(address)}/{int(length)}" if slash else str(prefix))
        except ValueError:
            out.add(str(prefix))
    return out


def add_reservations6(cfg, items):
    """Add IPv6 reservations to kea-dhcp6's configuration file. `items` is a list of `(subnet_id, reservation)`, each reservation as
    Kea writes one in a subnet (no `subnet-id` of its own). Returns (cfg, code): "ok"; "nosubnet"; "exists" when the file already
    reserves that client, or one of those addresses or prefixes, in that subnet; "invalid" for a reservation with no identifier Kea
    knows. Any code but "ok" leaves the configuration as it was. The address half of "exists" is Kea's own rule: where the
    configuration says `ip-reservations-unique: false` a second client may be reserved what another has."""
    cfg = copy.deepcopy(cfg)
    section = cfg.get("Dhcp6") if isinstance(cfg, dict) else None
    addresses_are_unique = not (isinstance(section, dict) and section.get("ip-reservations-unique") is False)
    holders = _holders(cfg, "Dhcp6", "subnet6")
    seen: dict = {}  # subnet id -> (identities, addresses) its list holds
    for subnet_id, reservation in items:
        holder = holders.get(subnet_id)
        if holder is None:
            return cfg, "nosubnet"
        id_name, hexed = _reservation_identity(reservation)
        if id_name is None or hexed is None:
            return cfg, "invalid"
        existing = holder.get("reservations")
        if not isinstance(existing, list):
            existing = []
            holder["reservations"] = existing
        wanted = _reserved6(reservation)
        if subnet_id not in seen:
            seen[subnet_id] = (
                {i for held in existing for i in _identities(held)},
                {a for held in existing for a in _reserved6(held)},
            )
        clients, taken = seen[subnet_id]
        if (id_name, hexed.upper()) in clients or (addresses_are_unique and wanted & taken):
            return cfg, "exists"
        added = copy.deepcopy(reservation)
        added.pop("subnet-id", None)
        existing.append(added)
        clients.update(_identities(added))
        taken |= _reserved6(added)
    return cfg, "ok"


def replace_reservation6(cfg, subnet_id, id_name, identifier_hex, new):
    """Put `new` in the place of the IPv6 reservation of one client in one subnet. Returns (cfg, code): "ok", "nochange", "notfound"
    when this configuration does not hold it, or "exists" when `new` holds an address or prefix that a different reservation of that
    subnet has (and the configuration does not say `ip-reservations-unique: false`). `new` may be a function, as in `replace_reservation4`."""
    cfg = copy.deepcopy(cfg)
    section = cfg.get("Dhcp6") if isinstance(cfg, dict) else None
    addresses_are_unique = not (isinstance(section, dict) and section.get("ip-reservations-unique") is False)
    holder = _reservation_holder6(cfg, subnet_id)
    existing = holder.get("reservations") if holder is not None else None
    if not isinstance(existing, list):
        return cfg, "notfound"
    for index, held in enumerate(existing):
        if _is_reservation_of(held, id_name, identifier_hex):
            replacement = new(copy.deepcopy(held)) if callable(new) else copy.deepcopy(new)
            replacement.pop("subnet-id", None)
            if replacement == held:
                return cfg, "nochange"
            wanted = _reserved6(replacement)
            if addresses_are_unique and any(
                wanted & _reserved6(another) for place, another in enumerate(existing) if place != index
            ):
                return cfg, "exists"
            existing[index] = replacement
            return cfg, "ok"
    return cfg, "notfound"


def delete_reservations6(cfg, targets):
    """Remove IPv6 reservations from kea-dhcp6's configuration file. `targets` is a list of `(subnet_id, id_name, identifier_hex)`.
    Returns (cfg, code): "ok" when at least one was there and is gone, "notfound" when this configuration held none of them."""
    cfg = copy.deepcopy(cfg)
    removed = 0
    for subnet_id, id_name, identifier_hex in targets:
        holder = _reservation_holder6(cfg, subnet_id)
        existing = holder.get("reservations") if holder is not None else None
        if not isinstance(existing, list):
            continue
        kept = [held for held in existing if not _is_reservation_of(held, id_name, identifier_hex)]
        removed += len(existing) - len(kept)
        existing[:] = kept
    return cfg, ("ok" if removed else "notfound")
