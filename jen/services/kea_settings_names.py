"""
jen/services/kea_settings_names.py
──────────────────────────────────
(Q283, F5) The words of the Kea settings page that a sentence of Jen's sends an operator to, in ONE place. Pure: no database, no Kea, no Flask.
"""


def no_dhcp6_address_where(first: bool) -> str:
    """WHERE a server's kea-dhcp6 address is set. The first server's is `[kea6] api_url`, the section Kea6 Control Plane of the Kea settings page; any other server's is its own row
    (IPv6 API URL) of the card Kea servers & high availability."""
    if first:
        return "Settings → Kea → Kea6 Control Plane"
    return "Settings → Kea → Kea servers & high availability (the server's IPv6 API URL)"
