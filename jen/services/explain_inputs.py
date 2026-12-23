"""
jen/services/explain_inputs.py
───────────────────────────────
v5.68.0-beta.2 (Q135) — the client Explain evaluates, built from everything Jen can know, with each input labeled by where
it came from. Pure: the caller hands in the lease row, what Kea's log said (jen/services/kea_log_inputs.py) and what the
person typed.

`jen.services.dhcp_explain.explain()` takes a client {mac, client_id, vendor_class, user_class, hostname, circuit_id,
remote_id, giaddr}; a class test that reads an input the client lacks is "undecided — supply …". Until v5.68.0-beta.2 the
Investigation page handed it the MAC alone. Now each input is filled from the best source there is, in this order (a later
source overrides an earlier one, and what was typed overrides everything):

    the VENDOR_CLASS_<…> class Kea listed as assigned   → vendor class                       ("Kea's log, assigned classes")
    the current lease row                               → client id, hostname                ("the lease")
    the lease's extended info (store-extended-info)     → circuit id, remote id              ("the lease's extended info")
    the client-id label on Kea's log lines              → client id                          ("Kea's log")
    the newest packet dump in Kea's log                 → hostname, vendor class, client id,
                                                          user class, circuit id, remote id  ("Kea's log, packet dump")
    typed into the form                                 → anything                           ("typed")

`giaddr` is never inferred: Kea logs it only inside the dump, and the dump's value belongs to a packet, not to the client.
"""

from __future__ import annotations

from jen.services import kea_log_inputs as _li

# `user_class` and `circuit_id` are the DISPLAY forms (text when the bytes are printable); `user_class_bytes` and `circuit_id_hex` are the
# bytes Kea received (v5.68.0-beta.10, Q145) - what a class test compares. A person may type either; Kea's own log supplies the bytes.
FIELDS = (
    "mac",
    "client_id",
    "vendor_class",
    "user_class",
    "user_class_bytes",
    "hostname",
    "circuit_id",
    "circuit_id_hex",
    "remote_id",
    "giaddr",
)
HEX_FIELDS = ("client_id", "user_class_bytes", "circuit_id_hex", "remote_id")

SOURCE_LABELS = {
    "mac": "the MAC you asked about",
    "lease": "the current lease",
    "lease-relay": "the lease's extended info",
    "log-classes": "Kea's log (assigned classes)",
    "log-label": "Kea's log",
    "log-packet": "Kea's log (packet dump)",
    "typed": "typed",
}


def _colon_hex(value: str) -> str:
    body = "".join(ch for ch in str(value or "") if ch in "0123456789abcdefABCDEF").lower()
    return ":".join(body[i : i + 2] for i in range(0, len(body), 2)) if body and len(body) % 2 == 0 else ""


def build(
    mac: str, *, typed: dict | None = None, lease: dict | None = None, log: dict | None = None, auto: bool = True
) -> dict:
    """The client and its provenance.

    `typed`: the form's values (any of FIELDS; blanks are ignored). `lease`: the newest active lease row
    (`client_subject.load_leases4` shape: `client_id` hex, `hostname`, `user_context`). `log`: {"classes": latest_classes(),
    "query": latest_query_data(), "cid": client_id_from_log()} — any may be None. `auto=False` turns every inferred source
    off, leaving the MAC and what was typed (the old behavior; `?auto=0`).

    Returns {"client": {field: value}, "sources": {field: key of SOURCE_LABELS}, "when": {field: "at <log timestamp>"},
    "assigned": the class list for explain(assigned_classes=) or None}."""
    client = dict.fromkeys(FIELDS, "")
    sources: dict[str, str] = {}
    when: dict[str, str] = {}
    client["mac"], sources["mac"] = (mac or "").lower(), "mac"

    def put(field, value, source, at=""):
        value = (value or "").strip() if isinstance(value, str) else value
        if value:
            client[field], sources[field] = value, source
            if at:
                when[field] = f"at {at}"
            else:
                when.pop(field, None)

    assigned = None
    if auto:
        log = log or {}
        classes = log.get("classes")
        if classes:
            assigned = {"classes": classes["classes"], "at": classes["at"]}
            if classes.get("before_config_change"):
                assigned["before_config_change"] = True
            # v5.68.0-beta.10 (Q145): a class list logged before the live config's newest revision is what Kea decided under an OLDER
            # config - labeled, not presented as the current decision
            stale = " (observed before the config changed)" if classes.get("before_config_change") else ""
            put("vendor_class", _li.vendor_class_from(classes["classes"]), "log-classes", classes["at"] + stale)
        if lease:
            put("client_id", _colon_hex(lease.get("client_id")), "lease")
            put("hostname", lease.get("hostname"), "lease")
            relay = _li.relay_info_from_user_context(lease.get("user_context"))
            put("circuit_id", relay["circuit_id"], "lease-relay")
            put("circuit_id_hex", relay["circuit_id_hex"], "lease-relay")
            put("remote_id", relay["remote_id"], "lease-relay")
        cid = log.get("cid")
        if cid:
            put("client_id", cid["client_id"], "log-label", cid["at"])
        query = log.get("query")
        if query:
            for field in (
                "hostname",
                "vendor_class",
                "client_id",
                "user_class",
                "user_class_bytes",
                "circuit_id",
                "circuit_id_hex",
                "remote_id",
            ):
                put(field, query.get(field), "log-packet", query["at"])
    for field, value in (typed or {}).items():
        if field in FIELDS and field != "mac":
            value = (value or "").strip()
            put(
                field, _colon_hex(value) or value if field in ("user_class_bytes", "circuit_id_hex") else value, "typed"
            )
    return {"client": client, "sources": sources, "when": when, "assigned": assigned}


def provenance(built: dict) -> list[dict]:
    """The inputs that have a value, for the 'inputs used' table: [{field, value, source, label, when}] in FIELDS order."""
    rows = []
    for field in FIELDS:
        value = built["client"].get(field)
        if value:
            key = built["sources"].get(field, "")
            rows.append(
                {
                    "field": field,
                    "value": value,
                    "source": key,
                    "label": SOURCE_LABELS.get(key, key),
                    "when": built["when"].get(field, ""),
                }
            )
    return rows


# ── a DHCPv6 client (Q283) ───────────────────────────────────────────────────────────────────────────────────────────────────────
#
# `jen.services.dhcp_explain6.explain6()` takes the client as the PACKET it sends: its DUID, its own options and the relays it came
# through. Each part is filled from the best source there is, and what was typed overrides it:
#
#     the hardware address Kea captured on a lease        → the MAC, when the DUID holds none        ("the current lease")
#     the newest packet dump in kea-dhcp6's log (55)      → every option of the client, every relay  ("Kea's log (packet dump)")
#     typed into the form                                 → interface, relay link-address, relay
#                                                           interface-id, option 79, vendor class,
#                                                           user class                               ("typed")
#
# The interface a packet arrived on is on kea-dhcp6's log at INFO, but it says how a client is selected only for a client that is
# directly connected, and the log says that only in the dump ("No relays traversed"). So the interface is used from the log only with
# a dump that shows no relay; otherwise it is typed. Nothing here is inferred from a lease's subnet.

FIELDS6 = (
    "duid",
    "interface",
    "link_address",
    "interface_id",
    "client_mac",
    "vendor_enterprise",
    "vendor_class",
    "user_class",
)
TYPED6 = tuple(f for f in FIELDS6 if f != "duid")

SOURCE_LABELS6 = {
    "duid": "the DUID you asked about",
    "duid-mac": "inside the DUID",
    "lease": "the current lease",
    "log-label": "Kea's log",
    "log-packet": "Kea's log (packet dump)",
    "typed": "typed",
}


def _text_or_hex(value: str) -> str:
    """What a person types for bytes: `0x…` or colon hex is hex, anything else is text. Returned as hex."""
    value = str(value or "").strip()
    if value[:2].lower() == "0x":
        return _li._hex_text(value[2:])
    if ":" in value and _li._hex_text(value):
        return _li._hex_text(value)
    return value.encode("utf-8").hex()


def _shown(hex_value) -> str:
    """Bytes for the table: text when printable, else colon hex."""
    body = _li._hex_text(hex_value or "")
    if not body:
        return ""
    raw = bytes.fromhex(body)
    return _li._printable(raw) if all(32 <= b < 127 for b in raw) else _colon_hex(body)


def build6(
    duid: str, *, given: dict | None = None, leases: list | None = None, log: dict | None = None, auto: bool = True
) -> dict:
    """The DHCPv6 client and its provenance.

    `given`: the form's values (any of TYPED6; blanks are ignored). `leases`: the client's current IPv6 leases
    (`client_subject.load_leases6_for` rows: `mac`, `mac_source`). `log`: `explain_context.read_log6`'s view ({"classes", "query",
    "subnet", "interface"}; any may be None). `auto=False` turns the lease and the log off.

    Returns {"client": the dict `explain6` takes, "values": {field: what the form shows}, "sources": {field: key of SOURCE_LABELS6},
    "when": {field: "at <log timestamp>"}, "assigned": the class list for explain6(assigned_classes=) or None, "selected": for
    explain6(selected_by_kea=) or None}."""
    body = _li.norm_duid(duid)
    client: dict = {"duid": body}
    values = dict.fromkeys(FIELDS6, "")
    values["duid"] = _colon_hex(body)
    sources: dict[str, str] = {"duid": "duid"}
    when: dict[str, str] = {}
    assigned = selected = None
    given = {k: str(v or "").strip() for k, v in (given or {}).items() if k in TYPED6 and str(v or "").strip()}

    def note(field, value, source, at=""):
        values[field], sources[field] = value, source
        if at:
            when[field] = f"at {at}"
        else:
            when.pop(field, None)

    if auto:
        log = log or {}
        for lease in leases or []:
            if lease.get("mac_source") == "hwaddr" and lease.get("mac"):
                client["mac"], client["mac_source"] = str(lease["mac"]).lower(), "hwaddr"
                break
        classes = log.get("classes")
        if classes:
            assigned = {"classes": classes["classes"], "at": classes["at"]}
            if classes.get("before_config_change"):
                assigned["before_config_change"] = True
        if log.get("subnet"):
            selected = dict(log["subnet"])
        query = log.get("query")
        if query:
            at = query["at"]
            client.update(
                options={int(c): v for c, v in query["options"].items()},
                options_complete=True,
                relays=[dict(r, options={int(c): v for c, v in r["options"].items()}) for r in query["relays"]],
                wants=list(query.get("wants") or []) or ["na", "pd"],
            )
            if query.get("msgtype") is not None:
                client["msgtype"] = query["msgtype"]
            if client["relays"]:
                nearest = client["relays"][-1]
                note("link_address", nearest.get("link_address") or "", "log-packet", at)
                if nearest["options"].get(18):
                    note("interface_id", _shown(nearest["options"][18]), "log-packet", at)
                if nearest["options"].get(79):
                    note("client_mac", _colon_hex(nearest["options"][79][4:]), "log-packet", at)
            elif log.get("interface"):
                client["interface"] = log["interface"]
                note("interface", log["interface"], "log-packet", at)
            vendor = _li._hex_text(client["options"].get(16) or "")
            if len(vendor) >= 8:
                note("vendor_enterprise", str(int(vendor[:8], 16)), "log-packet", at)
                if len(vendor) >= 12:
                    size = int(vendor[8:12], 16)
                    note("vendor_class", _shown(vendor[12 : 12 + 2 * size]), "log-packet", at)
            user = _li._hex_text(client["options"].get(15) or "")
            if len(user) >= 4:
                note("user_class", _shown(user[4 : 4 + 2 * int(user[:4], 16)]), "log-packet", at)
    # what was given overrides: it changes the packet the engine is given
    if given:
        options = dict(client.get("options") or {})
        relays = [dict(r, options=dict(r["options"])) for r in client.get("relays") or []]
        if given.get("interface"):
            client["interface"] = given["interface"]
            note("interface", given["interface"], "given")
            if "link_address" not in given and "interface_id" not in given:
                relays = []
        if any(given.get(f) for f in ("link_address", "interface_id", "client_mac")):
            if not relays:
                # a relay known only from what was given: an option nobody given is unknown, not absent
                relays = [{"link_address": "", "peer_address": "", "options": {}, "partial": True}]
            nearest = relays[-1]
            if given.get("link_address"):
                nearest["link_address"] = given["link_address"]
                note("link_address", given["link_address"], "given")
            if given.get("interface_id"):
                nearest["options"][18] = _text_or_hex(given["interface_id"])
                note("interface_id", given["interface_id"], "given")
            if given.get("client_mac"):
                mac = "".join(ch for ch in given["client_mac"].lower() if ch in "0123456789abcdef")
                if len(mac) == 12:
                    nearest["options"][79] = "0001" + mac
                    note("client_mac", _colon_hex(mac), "given")
            if not client.get("options_complete") and not given.get("interface"):
                client.pop("interface", None)
        if given.get("vendor_class") or given.get("vendor_enterprise"):
            try:
                enterprise = int(given.get("vendor_enterprise") or values["vendor_enterprise"] or 0)
            except ValueError:
                enterprise = 0
            data = bytes.fromhex(_text_or_hex(given.get("vendor_class") or values["vendor_class"] or ""))
            options[16] = (enterprise.to_bytes(4, "big") + (len(data).to_bytes(2, "big") + data if data else b"")).hex()
            note("vendor_enterprise", str(enterprise), "given")
            if data:
                note("vendor_class", given.get("vendor_class") or values["vendor_class"], "given")
        if given.get("user_class"):
            data = bytes.fromhex(_text_or_hex(given["user_class"]))
            options[15] = (len(data).to_bytes(2, "big") + data).hex()
            note("user_class", given["user_class"], "given")
        if options:
            client["options"] = options
        if relays or "relays" in client or given.get("interface"):
            # a relay built only from what was given is the one nearest the client, and Jen knows no more of the chain
            client["relays"] = relays
    return {
        "client": client,
        "values": values,
        "sources": sources,
        "when": when,
        "assigned": assigned,
        "selected": selected,
    }


def provenance6(built: dict) -> list[dict]:
    """The inputs that have a value, for the 'inputs used' table, in FIELDS6 order; then the MAC Kea can learn, when it can."""
    from jen.services import dhcp_explain6 as _x6

    rows = []
    for field in FIELDS6:
        value = built["values"].get(field)
        if value:
            key = built["sources"].get(field, "")
            rows.append(
                {
                    "field": field,
                    "value": value,
                    "source": key,
                    "label": SOURCE_LABELS6.get(key, key),
                    "when": built["when"].get(field, ""),
                }
            )
    mac, how = _x6.kea_mac(built["client"])
    if mac:
        rows.append({"field": "mac", "value": mac, "source": "kea", "label": how, "when": ""})
    return rows
