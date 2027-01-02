"""
jen/routes/api_spec.py
──────────────────────
v5.34.0 (Q33) — the OpenAPI 3.0 description of /api/v1/, as ONE Python
dict. Not introspected from Flask and not a new dependency: hand-kept,
and kept honest by tests/test_api_spec.py, which walks the app's URL
map and fails when a /api/v1/ route and this document disagree in
either direction (a route without a path entry, a path entry without a
route, or a method mismatch).

Served at GET /api/v1/openapi.json (no auth — like /api/v1/health; it
describes the surface, it doesn't expose data).
"""

_KEY = {"BearerKey": []}
_ERR = {"description": "Error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}


def _resp(desc, schema_ref):
    return {
        "description": desc,
        "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{schema_ref}"}}},
    }


def _q(name, desc, kind="string"):
    return {"name": name, "in": "query", "required": False, "schema": {"type": kind}, "description": desc}


def build_spec(version: str, base_url: str = "") -> dict:
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Jen REST API",
            "version": version,
            "description": (
                "Jen's integration API. Reads for Home Assistant, Zabbix and scripts; "
                "writes for reservations, device names and subnet notes with a key that has write access. "
                "A reservation write is made where Kea keeps its reservations, for IPv4 and for IPv6: in its database of reservations "
                "through its own commands, else in its configuration file, which Jen changes over SSH and then restarts the daemon. "
                "The IPv6 routes (subnets6, leases6, reservations6) answer 404 while IPv6 is off in Jen. Plugin endpoints, "
                "mounted under /api/v1/plugins/<plugin_id>/…, use the same Bearer key "
                "and the same write flag but are not listed here — each plugin documents its own "
                "endpoints in its README. This document itself is served at GET /api/v1/openapi.json "
                "with no auth, by design: it describes the surface, generated from "
                "one static description with no database access, so it never exposes anything beyond "
                "the version string above and this server's own URL."
            ),
        },
        "servers": [{"url": base_url or "/"}],
        "components": {
            "securitySchemes": {
                "BearerKey": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "An API key from Settings → Access & Security → API Keys (`jen_…`). "
                    "Write endpoints additionally need the key's *Allow writes* flag.",
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": {
                        "error": {"type": "string"},
                        "transport": {
                            "type": "string",
                            "enum": ["timeout", "connect", "error"],
                            "description": "On a 502 of a reservation create or delete: present when Jen could not get an answer from Kea. `timeout`: Kea may have applied the change, so read the reservation again before sending it a second time. `connect`: no answer came. A connection that was lost after the request was sent may have reached Kea. `error`: Kea's reply could not be read. Absent when Kea itself refused",
                        },
                    },
                    "required": ["error"],
                },
                "Health": {
                    "type": "object",
                    "description": "Unauthenticated. jen_version only - Kea's state and the "
                    "subnet count moved to the key-gated HealthKea, reconnaissance for no benefit to a caller "
                    "with no key.",
                    "properties": {"jen_version": {"type": "string"}},
                    "required": ["jen_version"],
                },
                "HealthKea": {
                    "type": "object",
                    "properties": {
                        "kea_up": {"type": "boolean"},
                        "kea_version": {"type": "string"},
                        "kea_checked_at": {"type": "string", "nullable": True},
                        "server": {"type": "string", "nullable": True},
                        "servers": {
                            "type": "array",
                            "description": "Every configured server's last known state (cached; no extra probe), v5.65.10.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "up": {"type": "boolean", "nullable": True},
                                    "version": {"type": "string", "nullable": True},
                                    "checked_at": {"type": "string", "nullable": True},
                                    "kea6": {"$ref": "#/components/schemas/Kea6Health"},
                                },
                            },
                        },
                        "subnets": {"type": "integer", "description": "Moved from the public Health body, v5.65.12."},
                    },
                },
                "Subnet": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                        "cidr": {"type": "string"},
                        "active_leases": {
                            "type": "integer",
                            "description": "Every active lease in the subnet, inside the pools or not.",
                        },
                        "reservations": {"type": "integer"},
                        "pool_size": {
                            "type": "integer",
                            "description": "The total of every pool (ranges and CIDRs, merged).",
                        },
                        "pools": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Each pool as Kea writes it.",
                        },
                        "pool_used": {
                            "type": "integer",
                            "description": "Active leases INSIDE the pools. Absent when Kea's configuration could not be read.",
                        },
                        "utilization_pct": {"type": "number", "description": "pool_used over pool_size."},
                        "peak_30d": {
                            "type": "integer",
                            "nullable": True,
                            "description": "Highest active-lease count in the last 30 days of snapshots.",
                        },
                        "trend_per_day": {
                            "type": "number",
                            "nullable": True,
                            "description": "Least-squares slope of the daily peaks, leases per day; null until 7 days of history.",
                        },
                        "days_to_90pct": {
                            "type": "integer",
                            "nullable": True,
                            "description": "Days until the trend reaches 90% of the pool; null when flat, falling, beyond 365 days or unknown.",
                        },
                        "forecast": {
                            "type": "string",
                            "enum": ["rising", "flat", "falling", "insufficient", "no-pool"],
                        },
                    },
                },
                "SubnetList": {
                    "type": "object",
                    "properties": {
                        "subnets": {"type": "array", "items": {"$ref": "#/components/schemas/Subnet"}},
                        "count": {"type": "integer"},
                    },
                },
                "Subnet6": {
                    "type": "object",
                    "description": "An IPv6 subnet. A figure that could not be read, or that does not exist (a pool that is not finite has no capacity), is null, never 0. `not_read` holds the sentence for each of `active` and `reserved` that could not be read. A pool figure (`na_*`, `pd_*`) is null both where the pool is not finite and where Jen could not read kea-dhcp6's configuration for it: the two are not told apart, and `not_read` says nothing for them.",
                    "properties": {
                        "id": {
                            "type": "integer",
                            "description": "The IPv6 subnet's own id: a numbering of its own, not an IPv4 subnet's.",
                        },
                        "name": {"type": "string"},
                        "cidr": {"type": "string"},
                        "paired_subnet4_id": {
                            "type": "integer",
                            "nullable": True,
                            "description": "The IPv4 subnet this one is paired with; a key limited to IPv4 subnets reaches an IPv6 subnet only through its pair.",
                        },
                        "active": {"type": "integer", "nullable": True, "description": "Current leases of every type."},
                        "reserved": {
                            "type": "integer",
                            "nullable": True,
                            "description": "Clients with a reservation in the subnet.",
                        },
                        "na_capacity": {"type": "integer", "nullable": True},
                        "na_used": {"type": "integer", "nullable": True},
                        "na_pct": {"type": "number", "nullable": True},
                        "pd_capacity": {"type": "integer", "nullable": True},
                        "pd_used": {"type": "integer", "nullable": True},
                        "pd_pct": {"type": "number", "nullable": True},
                        "not_read": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "Subnet6List": {
                    "type": "object",
                    "properties": {
                        "subnets": {"type": "array", "items": {"$ref": "#/components/schemas/Subnet6"}},
                        "count": {"type": "integer"},
                    },
                },
                "Lease6": {
                    "type": "object",
                    "properties": {
                        "address": {
                            "type": "string",
                            "description": "A delegated prefix is given by its own address, with `prefix_len`.",
                        },
                        "prefix_len": {"type": "integer", "description": "128 for an address."},
                        "lease_type": {"type": "string", "enum": ["IA_NA", "IA_TA", "IA_PD"]},
                        "duid": {"type": "string", "description": "Capital hex, no separators."},
                        "iaid": {"type": "integer"},
                        "mac": {
                            "type": "string",
                            "description": "Kea's captured hardware address, else the one inside the DUID, else empty.",
                        },
                        "mac_source": {"type": "string", "enum": ["hwaddr", "duid", ""]},
                        "hostname": {"type": "string"},
                        "subnet_id": {"type": "integer"},
                        "subnet_name": {"type": "string"},
                        "obtained": {"type": "string", "nullable": True},
                        "expires": {"type": "string", "nullable": True},
                        "valid_lifetime": {"type": "integer"},
                        "expired": {"type": "boolean"},
                    },
                },
                "Lease6List": {
                    "type": "object",
                    "properties": {
                        "leases": {"type": "array", "items": {"$ref": "#/components/schemas/Lease6"}},
                        "count": {"type": "integer", "description": "The leases in this answer."},
                        "total": {
                            "type": "integer",
                            "description": "Every lease the filters select, before `limit` and `page`.",
                        },
                    },
                },
                "Lease6ByDuid": {
                    "type": "object",
                    "description": "One DUID can hold an address and a delegated prefix at once: every current lease it has in a subnet the key may see.",
                    "properties": {
                        "duid": {"type": "string"},
                        "leases": {"type": "array", "items": {"$ref": "#/components/schemas/Lease6"}},
                    },
                },
                "Reservation6": {
                    "type": "object",
                    "properties": {
                        "key": {
                            "type": "string",
                            "nullable": True,
                            "description": "The reservation's name: 6~<IPv6 subnet id>~<identifier type>~<identifier in hex>. What DELETE /api/v1/reservations6/{res_key} takes.",
                        },
                        "subnet_id": {
                            "type": "integer",
                            "nullable": True,
                            "description": "null for a global reservation (kea-dhcp6's own, not in a subnet).",
                        },
                        "subnet_name": {"type": "string", "description": '"Global" for a global reservation.'},
                        "identifier_type": {
                            "type": "string",
                            "description": "duid, hw-address, or another kind kea-dhcp6 has.",
                        },
                        "identifier": {"type": "string", "description": "Colon-separated lowercase bytes."},
                        "hostname": {"type": "string"},
                        "addresses": {"type": "array", "items": {"type": "string"}},
                        "prefixes": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Delegated prefixes, address/length.",
                        },
                        "source": {
                            "type": "string",
                            "enum": ["database", "config"],
                            "description": "Where kea-dhcp6 keeps the reservation: a hosts database, or its configuration file",
                        },
                    },
                },
                "Reservation6List": {
                    "type": "object",
                    "properties": {
                        "reservations": {"type": "array", "items": {"$ref": "#/components/schemas/Reservation6"}},
                        "count": {"type": "integer", "description": "The reservations in this answer."},
                        "total": {
                            "type": "integer",
                            "description": "Every reservation the filters select, before `limit` and `page`.",
                        },
                    },
                },
                "Reservation6Create": {
                    "type": "object",
                    "required": ["subnet_id", "identifier_type", "identifier"],
                    "description": "At least one of `addresses`, `prefixes` and `hostname`.",
                    "properties": {
                        "subnet_id": {"type": "integer", "description": "An IPv6 subnet id."},
                        "identifier_type": {"type": "string", "enum": ["duid", "hw-address"]},
                        "identifier": {
                            "type": "string",
                            "description": "Hex, with or without colons; a hardware address is 6 bytes.",
                        },
                        "hostname": {"type": "string"},
                        "addresses": {"type": "array", "items": {"type": "string"}, "example": ["2001:db8:1::50"]},
                        "prefixes": {"type": "array", "items": {"type": "string"}, "example": ["2001:db8:2::/56"]},
                    },
                },
                "Reservation6Deleted": {
                    "type": "object",
                    "properties": {
                        "deleted": {"type": "string", "description": "The key the request named."},
                        "copy_remains": {
                            "type": "boolean",
                            "description": "Present (true) when the reservation was taken out of kea-dhcp6's configuration file and its database of reservations holds a copy that Kea uses now.",
                        },
                    },
                },
                "PacketHealth": {
                    "type": "object",
                    "nullable": True,
                    "description": "null until the server has two statistic-get-all snapshots.",
                    "properties": {
                        "status": {"type": "string", "enum": ["ok", "warn", "fail", "no_traffic"]},
                        "window_minutes": {"type": "integer", "description": "Actual minutes of data covered."},
                        "rates": {
                            "type": "object",
                            "description": "pkt4-*/v4-* counter name to per-minute rate over the window.",
                            "additionalProperties": {"type": "number"},
                        },
                    },
                },
                "Server": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                        "role": {"type": "string"},
                        "up": {"type": "boolean"},
                        "ha_state": {"type": "string", "nullable": True},
                        "ha_partner_unreachable": {
                            "type": "boolean",
                            "description": "true while `ha_state` is `hot-standby` or `load-balancing` and the server's own `status-get` says its partner is not answering, as the alert loop last read it. `ha_state` itself stays Kea's own word. A standby in this state answers no client until Kea makes it `partner-down`.",
                        },
                        "version": {"type": "string"},
                        "packet_health": {"$ref": "#/components/schemas/PacketHealth"},
                        "kea6": {
                            "allOf": [
                                {"$ref": "#/components/schemas/Kea6Health"},
                                {
                                    "type": "object",
                                    "properties": {
                                        "ha_state": {
                                            "type": "string",
                                            "nullable": True,
                                            "description": "kea-dhcp6's own HA state (its `ha-heartbeat`), as the alert loop last found the server's kea-dhcp6 answering. null when it was not asked (more than one server and an answering kea-dhcp6 are needed), did not answer, or runs no HA hook.",
                                        },
                                        "ha_partner_unreachable": {
                                            "type": "boolean",
                                            "description": "As the server's own `ha_partner_unreachable`, for kea-dhcp6.",
                                        },
                                    },
                                },
                            ]
                        },
                    },
                },
                "Kea6Health": {
                    "type": "object",
                    "description": "This server's kea-dhcp6, as Jen last learned it (cached: nothing is asked of Kea for this request). Present only while IPv6 is on in Jen. `configured` and `up` are null when nothing is known yet; `configured` false means Jen has no kea-dhcp6 address for the server, and then `up` is null.",
                    "properties": {
                        "configured": {"type": "boolean", "nullable": True},
                        "up": {"type": "boolean", "nullable": True},
                        "version": {"type": "string", "nullable": True},
                        "checked_at": {"type": "string", "nullable": True},
                    },
                },
                "ServerList": {
                    "type": "object",
                    "properties": {
                        "servers": {"type": "array", "items": {"$ref": "#/components/schemas/Server"}},
                        "count": {"type": "integer"},
                    },
                },
                "Lease": {
                    "type": "object",
                    "properties": {
                        "ip": {"type": "string"},
                        "mac": {"type": "string"},
                        "hostname": {"type": "string"},
                        "subnet_id": {"type": "integer"},
                        "subnet_name": {"type": "string"},
                        "obtained": {"type": "string", "nullable": True},
                        "expires": {"type": "string", "nullable": True},
                        "valid_lifetime": {"type": "integer"},
                        "manufacturer": {
                            "type": "string",
                            "description": "From the MAC's vendor prefix; only in the list.",
                        },
                        "device_type": {"type": "string", "description": "Jen's classification; only in the list."},
                        "active": {"type": "boolean", "description": "Only in the single-lease answer."},
                    },
                },
                "LeaseList": {
                    "type": "object",
                    "properties": {
                        "leases": {"type": "array", "items": {"$ref": "#/components/schemas/Lease"}},
                        "count": {"type": "integer"},
                    },
                },
                "Device": {
                    "type": "object",
                    "properties": {
                        "mac": {"type": "string"},
                        "device_name": {"type": "string"},
                        "owner": {"type": "string"},
                        "last_ip": {"type": "string"},
                        "last_hostname": {"type": "string"},
                        "subnet_name": {"type": "string"},
                        "first_seen": {"type": "string", "nullable": True},
                        "last_seen": {"type": "string", "nullable": True},
                        "days_inactive": {"type": "integer", "description": "Only in the list."},
                        "online": {"type": "boolean", "description": "Only in the single-device answer."},
                        "current_lease": {
                            "type": "object",
                            "nullable": True,
                            "description": "Only in the single-device answer: the active lease, when there is one in a subnet the key covers.",
                            "properties": {
                                "ip": {"type": "string"},
                                "hostname": {"type": "string"},
                                "obtained": {"type": "string", "nullable": True},
                                "expires": {"type": "string", "nullable": True},
                            },
                        },
                    },
                },
                "DeviceUpdated": {
                    "type": "object",
                    "description": "What a PATCH answers: the fields it can set, as stored.",
                    "properties": {
                        "mac": {"type": "string"},
                        "name": {"type": "string", "nullable": True},
                        "owner": {"type": "string", "nullable": True},
                        "notes": {"type": "string", "nullable": True},
                        "last_ip": {"type": "string", "nullable": True},
                        "subnet_id": {"type": "integer", "nullable": True},
                    },
                },
                "DeviceList": {
                    "type": "object",
                    "properties": {
                        "devices": {"type": "array", "items": {"$ref": "#/components/schemas/Device"}},
                        "count": {"type": "integer"},
                    },
                },
                "Reservation": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "integer", "nullable": True},
                        "key": {
                            "type": "string",
                            "description": "The reservation's name on every store: <IPv4 subnet id>~<identifier type>~<identifier in hex>",
                        },
                        "ip": {"type": "string"},
                        "mac": {"type": "string"},
                        "hostname": {"type": "string"},
                        "subnet_id": {"type": "integer"},
                        "subnet_name": {"type": "string"},
                        "source": {
                            "type": "string",
                            "enum": ["database", "config"],
                            "description": "Where Kea keeps the reservation: a hosts database, or its configuration file",
                        },
                    },
                },
                "ReservationList": {
                    "type": "object",
                    "properties": {
                        "reservations": {"type": "array", "items": {"$ref": "#/components/schemas/Reservation"}},
                        "count": {"type": "integer"},
                    },
                },
                "ReservationCreate": {
                    "type": "object",
                    "required": ["subnet_id", "ip", "mac"],
                    "properties": {
                        "subnet_id": {"type": "integer"},
                        "ip": {"type": "string", "example": "10.0.0.50"},
                        "mac": {"type": "string", "example": "aa:bb:cc:dd:ee:ff"},
                        "hostname": {"type": "string"},
                        "dns": {"type": "string", "description": "Per-host domain-name-servers override"},
                        "notes": {"type": "string", "description": "Kept in Jen's reservation_notes"},
                    },
                },
                "ReservationDeleted": {
                    "type": "object",
                    "properties": {
                        "deleted": {
                            "description": "What the request named: the host id (an integer) or the key (a string)",
                            "oneOf": [{"type": "integer"}, {"type": "string"}],
                        },
                        "key": {"type": "string"},
                        "ip": {"type": "string"},
                        "mac": {"type": "string"},
                        "subnet_id": {"type": "integer"},
                    },
                },
                "DevicePatch": {
                    "type": "object",
                    "description": "Any subset; null clears a field.",
                    "properties": {
                        "name": {"type": "string", "nullable": True},
                        "owner": {"type": "string", "nullable": True},
                        "notes": {"type": "string", "nullable": True},
                    },
                },
                "SubnetNotes": {
                    "type": "object",
                    "properties": {"text": {"type": "string", "description": "Empty string clears the note"}},
                },
                "SubnetNotesResult": {
                    "type": "object",
                    "properties": {"subnet_id": {"type": "integer"}, "notes": {"type": "string"}},
                },
                "Event": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "ts": {"type": "string"},
                        "kind": {"type": "string"},
                        "mac": {"type": "string", "nullable": True},
                        "ip": {"type": "string", "nullable": True},
                        "subnet_id": {"type": "integer", "nullable": True},
                        "hostname": {"type": "string", "nullable": True},
                        "server": {"type": "string", "nullable": True},
                        "actor": {"type": "string", "nullable": True},
                        "detail": {"type": "string"},
                    },
                },
                "EventList": {
                    "type": "object",
                    "properties": {
                        "events": {"type": "array", "items": {"$ref": "#/components/schemas/Event"}},
                        "count": {"type": "integer"},
                    },
                },
                "Timeline": {
                    "type": "object",
                    "description": "The merged view GET /timeline renders — the same one Event rows plus device/lease/reservation bookends, for one MAC.",
                    "properties": {
                        "mac": {"type": "string"},
                        "ip": {"type": "string"},
                        "subnet_id": {"type": "integer", "nullable": True},
                        "device": {"type": "object", "nullable": True},
                        "lease": {"type": "object", "nullable": True},
                        "reservation": {"type": "object", "nullable": True},
                        "rows": {
                            "type": "array",
                            "description": "events, audit_log and alert_log rows merged and sorted newest-first.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "ts": {"type": "string"},
                                    "kind": {"type": "string"},
                                    "source": {"type": "string", "enum": ["event", "audit", "alert"]},
                                    "detail": {"type": "string"},
                                    "subnet_id": {"type": "integer", "nullable": True},
                                },
                            },
                        },
                    },
                },
                "HealthCheck": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "title": {"type": "string"},
                        "group": {"type": "string"},
                        "status": {"type": "string", "enum": ["ok", "warn", "fail", "skip"]},
                        "detail": {"type": "string"},
                        "fix_hint": {"type": "string"},
                        "fix_url": {"type": "string"},
                        "elapsed_ms": {"type": "integer"},
                        "link": {"type": "string"},
                        "link_label": {"type": "string"},
                    },
                },
                "HealthSummary": {
                    "type": "object",
                    "properties": {
                        "ok": {"type": "integer"},
                        "warn": {"type": "integer"},
                        "fail": {"type": "integer"},
                        "skip": {"type": "integer"},
                    },
                },
                "HealthChecksResult": {
                    "type": "object",
                    "properties": {
                        "checked_at": {"type": "string"},
                        "summary": {"$ref": "#/components/schemas/HealthSummary"},
                        "checks": {"type": "array", "items": {"$ref": "#/components/schemas/HealthCheck"}},
                    },
                },
                "ReadinessSummary": {
                    "type": "object",
                    "description": "ready is true only once every non-skipped readiness check is ok and Kea's configuration was read for credentials Kea 3.2 refuses.",
                    "properties": {
                        "ready": {"type": "boolean"},
                        "actions": {"type": "integer", "description": "warn + fail count"},
                        "checked": {"type": "integer", "description": "non-skipped check count"},
                        "unread": {
                            "type": "boolean",
                            "description": "the credentials in Kea's configuration were not all read, so ready is false",
                        },
                    },
                },
                "HealthReadinessResult": {
                    "type": "object",
                    "properties": {
                        "checked_at": {"type": "string"},
                        "summary": {"$ref": "#/components/schemas/ReadinessSummary"},
                        "checks": {"type": "array", "items": {"$ref": "#/components/schemas/HealthCheck"}},
                    },
                },
            },
        },
        "paths": {
            "/api/v1/health": {
                "get": {
                    "summary": "Jen version and the last known Kea status, from cache (no auth; never calls Kea)",
                    "responses": {"200": _resp("OK", "Health")},
                }
            },
            "/api/v1/health/kea": {
                "get": {
                    "summary": "A live probe of the ACTIVE Kea server: may take as long as the Kea API timeout when it is unreachable",
                    "security": [_KEY],
                    "responses": {"200": _resp("OK", "HealthKea"), "401": _ERR},
                }
            },
            "/api/v1/health/checks": {
                "get": {
                    "summary": "The Health Center run as JSON",
                    "security": [_KEY],
                    "responses": {"200": _resp("OK", "HealthChecksResult"), "401": _ERR},
                }
            },
            "/api/v1/health/readiness": {
                "get": {
                    "summary": "Just the Kea 3.2 readiness group",
                    "security": [_KEY],
                    "responses": {"200": _resp("OK", "HealthReadinessResult"), "401": _ERR},
                }
            },
            "/api/v1/subnets": {
                "get": {
                    "summary": "Subnet utilization",
                    "security": [_KEY],
                    "responses": {"200": _resp("OK", "SubnetList"), "401": _ERR},
                }
            },
            "/api/v1/servers": {
                "get": {
                    "summary": "Kea servers, HA state and packet health",
                    "security": [_KEY],
                    "responses": {"200": _resp("OK", "ServerList"), "401": _ERR},
                }
            },
            "/api/v1/subnets6": {
                "get": {
                    "summary": "IPv6 subnets with their lease, reservation and pool figures (404 while IPv6 is off)",
                    "security": [_KEY],
                    "responses": {"200": _resp("OK", "Subnet6List"), "401": _ERR, "404": _ERR, "503": _ERR},
                }
            },
            "/api/v1/events": {
                "get": {
                    "summary": "Raw event stream rows",
                    "security": [_KEY],
                    "parameters": [
                        _q("mac", "Filter by MAC"),
                        _q("ip", "Filter by IP"),
                        _q("kind", "Filter by exact kind, e.g. lease.new"),
                        _q("since", "ISO 8601 date/datetime — only rows at or after it"),
                        _q("limit", "Max rows, default 200, max 1000", "integer"),
                    ],
                    "responses": {"200": _resp("OK", "EventList"), "400": _ERR, "401": _ERR},
                }
            },
            "/api/v1/timeline/{mac}": {
                "get": {
                    "summary": "One client's merged timeline",
                    "security": [_KEY],
                    "parameters": [{"name": "mac", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": _resp("OK", "Timeline"), "400": _ERR, "401": _ERR, "403": _ERR},
                }
            },
            "/api/v1/leases": {
                "get": {
                    "summary": "Active leases",
                    "security": [_KEY],
                    "parameters": [
                        _q("subnet", "Subnet name or id"),
                        _q("mac", "Filter by MAC"),
                        _q("hostname", "Filter by hostname (substring)"),
                        _q("limit", "Max rows, default 200, max 1000", "integer"),
                    ],
                    "responses": {"200": _resp("OK", "LeaseList"), "401": _ERR},
                }
            },
            "/api/v1/leases/{mac}": {
                "get": {
                    "summary": "One device's current lease",
                    "security": [_KEY],
                    "parameters": [{"name": "mac", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": _resp("OK", "Lease"), "401": _ERR, "404": _ERR},
                }
            },
            "/api/v1/leases6": {
                "get": {
                    "summary": "Current IPv6 leases, a page at a time (404 while IPv6 is off)",
                    "security": [_KEY],
                    "parameters": [
                        _q("subnet", "IPv6 subnet name or id"),
                        _q("type", "na (addresses) or pd (delegated prefixes)"),
                        _q("search", "Part of an address, a hostname or a DUID"),
                        _q("expired", "1: include leases past their end"),
                        _q("limit", "Rows per page, 1 to 1000, default 200", "integer"),
                        _q("page", "Page number, from 1", "integer"),
                    ],
                    "responses": {
                        "200": _resp("OK", "Lease6List"),
                        "400": _ERR,
                        "401": _ERR,
                        "404": _ERR,
                        "503": _ERR,
                    },
                }
            },
            "/api/v1/leases6/{duid}": {
                "get": {
                    "summary": "One client's current IPv6 leases, by DUID (hex, with or without colons)",
                    "security": [_KEY],
                    "parameters": [{"name": "duid", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {
                        "200": _resp("OK", "Lease6ByDuid"),
                        "400": _ERR,
                        "401": _ERR,
                        "404": _ERR,
                        "503": _ERR,
                    },
                }
            },
            "/api/v1/devices": {
                "get": {
                    "summary": "Device inventory",
                    "security": [_KEY],
                    "parameters": [
                        _q("mac", "Filter by MAC"),
                        _q("name", "Filter by name (substring)"),
                        _q("subnet", "Subnet name or id"),
                        _q("limit", "Max rows", "integer"),
                    ],
                    "responses": {"200": _resp("OK", "DeviceList"), "401": _ERR},
                }
            },
            "/api/v1/devices/{mac}": {
                "get": {
                    "summary": "One device with online status and current lease",
                    "security": [_KEY],
                    "parameters": [{"name": "mac", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": _resp("OK", "Device"), "401": _ERR, "404": _ERR},
                },
                "patch": {
                    "summary": "Set a device's name, owner and/or notes (write key)",
                    "security": [_KEY],
                    "parameters": [{"name": "mac", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/DevicePatch"}}},
                    },
                    "responses": {
                        "200": _resp("Updated", "DeviceUpdated"),
                        "400": _ERR,
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "429": _ERR,
                    },
                },
            },
            "/api/v1/reservations": {
                "get": {
                    "summary": "Reservations",
                    "security": [_KEY],
                    "parameters": [_q("subnet", "Subnet name or id"), _q("limit", "Max rows", "integer")],
                    "responses": {"200": _resp("OK", "ReservationList"), "401": _ERR},
                },
                "post": {
                    "summary": "Create a reservation: in Kea's hosts database through its host_cmds hook, else in its configuration file (write key)",
                    "security": [_KEY],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ReservationCreate"}}},
                    },
                    "responses": {
                        "201": _resp("Created", "Reservation"),
                        "400": _ERR,
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "409": {
                            "description": "Kea's configuration file was not changed (the lines of the change set in `error`)",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                        },
                        "429": _ERR,
                        "502": {
                            "description": "Kea refused (its own message in `error`)",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                        },
                    },
                },
            },
            "/api/v1/reservations/{host_id}": {
                "delete": {
                    "summary": "Delete a reservation by Kea host id (write key; only where Jen reads Kea's hosts table)",
                    "security": [_KEY],
                    "parameters": [{"name": "host_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {
                        "200": _resp("Deleted", "ReservationDeleted"),
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "409": {
                            "description": "This install does not read reservations from Kea's database, so a reservation has no row id: delete it by its key",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                        },
                        "429": _ERR,
                        "502": _ERR,
                    },
                }
            },
            "/api/v1/reservations/{res_key}": {
                "delete": {
                    "summary": "Delete a reservation by its key (write key)",
                    "security": [_KEY],
                    "parameters": [{"name": "res_key", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {
                        "200": _resp("Deleted", "ReservationDeleted"),
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "429": _ERR,
                        "502": _ERR,
                    },
                }
            },
            "/api/v1/reservations6": {
                "get": {
                    "summary": "IPv6 reservations wherever kea-dhcp6 keeps them, a page at a time; a 503 where the configuration file's reservations could not be read (404 while IPv6 is off)",
                    "security": [_KEY],
                    "parameters": [
                        _q("subnet", "IPv6 subnet name or id"),
                        _q("search", "Part of a hostname, an identifier, an address or a prefix"),
                        _q("limit", "Rows per page, 1 to 1000, default 200", "integer"),
                        _q("page", "Page number, from 1", "integer"),
                    ],
                    "responses": {
                        "200": _resp("OK", "Reservation6List"),
                        "400": _ERR,
                        "401": _ERR,
                        "404": _ERR,
                        "503": _ERR,
                    },
                },
                "post": {
                    "summary": "Create an IPv6 reservation: in kea-dhcp6's hosts database through its own commands, else in its configuration file (write key)",
                    "security": [_KEY],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Reservation6Create"}}
                        },
                    },
                    "responses": {
                        "201": _resp("Created", "Reservation6"),
                        "400": _ERR,
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "409": {
                            "description": "That client or an address is already reserved in the subnet, or kea-dhcp6's configuration file was not changed (the reason in `error`)",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                        },
                        "429": _ERR,
                        "502": {
                            "description": "Kea refused (its own message in `error`)",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
                        },
                        "503": _ERR,
                    },
                },
            },
            "/api/v1/reservations6/{res_key}": {
                "delete": {
                    "summary": "Delete an IPv6 reservation by its key (write key)",
                    "security": [_KEY],
                    "parameters": [{"name": "res_key", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {
                        "200": _resp("Deleted", "Reservation6Deleted"),
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "429": _ERR,
                        "502": _ERR,
                        "503": _ERR,
                    },
                }
            },
            "/api/v1/subnets/{subnet_id}/notes": {
                "post": {
                    "summary": "Set the subnet's note (write key)",
                    "security": [_KEY],
                    "parameters": [
                        {"name": "subnet_id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/SubnetNotes"}}},
                    },
                    "responses": {
                        "200": _resp("Saved", "SubnetNotesResult"),
                        "400": _ERR,
                        "401": _ERR,
                        "403": _ERR,
                        "404": _ERR,
                        "429": _ERR,
                    },
                }
            },
            "/api/v1/openapi.json": {
                "get": {
                    "summary": "This document (no auth)",
                    "responses": {"200": {"description": "OpenAPI 3.0 document"}},
                }
            },
        },
    }


def flask_rule_to_openapi_path(rule: str) -> str:
    """`/api/v1/devices/<mac>` → `/api/v1/devices/{mac}`;
    `/x/<int:host_id>` → `/x/{host_id}`."""
    import re

    return re.sub(r"<(?:[a-z]+:)?([A-Za-z_]+)>", r"{\1}", rule)
