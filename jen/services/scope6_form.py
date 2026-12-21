"""
jen/services/scope6_form.py
────────────────────────────
(Q280) The second list of the Users page and the API keys page: "IPv6 subnets of their own", the IPv6 subnets an account or a key is given
by their OWN id (`users.subnet6_access`, `api_keys.subnet6_access`), beside the ones it reaches through a paired IPv4 subnet
(`jen.services.access.subnet6_visible`, the one rule). This module is the two pages' shared part: whether the list is offered, the checkboxes
with the words that say what each IPv6 subnet is paired with, and the one parser of what a form posts. It decides nothing about who may see
what: that is `access.py`.
"""

import json

from jen.services.text import is_whole

#: the refusal of an id that is not an IPv6 subnet of Jen's config (subnet 0, kea-dhcp6's global reservations, is never one)
NOT_KNOWN = "An IPv6 subnet in the list is not one Jen knows. Nothing was changed."
#: the same for a key, whose creator may give only the IPv6 subnets they can see themselves
NOT_YOURS = "An IPv6 subnet in the list is not one you can see. No key was created."


def offered() -> bool:
    """Is the second list on the page at all? Only with IPv6 on in Jen and at least one IPv6 subnet in its config: with IPv6 off the pages are as
    they were, and a stored list is neither shown nor changed."""
    from jen import extensions
    from jen.services import kea6

    return bool(extensions.SUBNET6_MAP) and kea6.is_ipv6_enabled()


def choices(subnet6_map) -> list:
    """The checkboxes: `[{"id", "name", "cidr", "paired"}]` of `subnet6_map`, `paired` the NAME of the IPv4 subnet it is paired with, or None for
    one that is not paired (a pairing to a subnet Jen does not list is not paired for the page's words)."""
    from flask_login import current_user

    from jen import extensions
    from jen.services.access import paired_v4_id

    out = []
    for sid, info in sorted(subnet6_map.items()):
        paired = paired_v4_id(sid)
        v4 = extensions.SUBNET_MAP.get(paired) if paired is not None else None
        # (Q281) naming a subnet is access to it: a pair the caller may not see is not named, and with no caller at all (outside a request) none is
        caller = current_user._get_current_object()
        hidden = v4 is not None and not (caller is not None and caller.can_access_subnet(paired))
        out.append(
            {
                "id": sid,
                "name": info.get("name") or f"IPv6 subnet {sid}",
                "cidr": info.get("cidr") or "",
                "paired": ("an IPv4 subnet you do not have" if hidden else (v4.get("name") or f"subnet {paired}"))
                if v4
                else None,
            }
        )
    return out


def read(raw_ids, allowed, sentence=NOT_KNOWN):
    """What a form's IPv6 list means: `(True, value)` with `value` None for nothing ticked, else the JSON list of ids, sorted, each once; or
    `(False, sentence)` for a list that is refused whole. `allowed` is the `{id: info}` map the caller may give (Jen's whole map for an
    account, the creator's own for a key). An id that is not a whole number, or is not in `allowed`, refuses the list: nothing is dropped one id
    short and nothing falls back to wider."""
    raw_ids = [s for s in (raw_ids or []) if s != ""]
    if not raw_ids:
        return True, None
    if not all(is_whole(s) for s in raw_ids):
        return False, sentence
    ids = sorted({int(s) for s in raw_ids})
    if any(i not in allowed for i in ids):
        return False, sentence
    return True, json.dumps(ids)
