"""
tests/test_q283_section_names.py
────────────────────────────────
Q283 (F5) - the section of the Kea settings page that holds a kea-dhcp6 address is named right, by ONE definition (`kea_settings_names.no_dhcp6_address_where`).
The first server's is the section Kea6 Control Plane; any other server's is its own row of the card Kea servers & high availability. The page's own titles are the words.
Pure: runs under `--noconftest`.
"""

import pathlib

from jen.services import kea_settings_names as names

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestTheSectionIsNamedWhereTheAddressIs:
    def test_the_first_server_is_kea6_control_plane_and_any_other_is_its_own_row(self):
        assert names.no_dhcp6_address_where(True) == "Settings → Kea → Kea6 Control Plane"
        other = names.no_dhcp6_address_where(False)
        assert "Kea servers & high availability" in other and "IPv6 API URL" in other and "Control Plane" not in other

    def test_the_names_are_the_titles_of_the_settings_page(self):
        page = (ROOT / "templates" / "settings_kea.html").read_text(encoding="utf-8")
        assert (
            "Kea6 Control Plane" in page
            and "Kea servers &amp; high availability" in page
            and "<label>IPv6 API URL</label>" in page
        )

    def test_no_sentence_anywhere_names_the_section_by_its_old_name(self):
        hits = []
        for folder in ("jen", "templates", "plugins", "docs"):
            for path in (ROOT / folder).rglob("*"):
                if path.suffix in (".py", ".html", ".md", ".json") and "Kea6 Control Socket" in path.read_text(
                    encoding="utf-8", errors="ignore"
                ):
                    hits.append(path.relative_to(ROOT).as_posix())
        assert hits == []


class TestTheRefusalNamesItFor:
    def test_the_card_refusal_names_the_servers_own_place(self, monkeypatch):
        from jen import extensions
        from jen.routes.settings import kea_transport

        first, second = {"id": 1, "name": "kea-a"}, {"id": 2, "name": "kea-b"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [first, second])
        assert "Kea6 Control Plane" in kea_transport._no_dhcp6_address(first)
        said = kea_transport._no_dhcp6_address(second)
        assert "Kea servers & high availability" in said and "has no kea-dhcp6 address" in said
