"""
tests/test_q283_page_helper.py
──────────────────────────────
Q283 (A11) - `tests/_page.without_the_clock` and the tests that read a whole page for a short needle. Pure: runs under `--noconftest`.

`tests/test_q252_a.py` asserted `"1064" not in page` and `tests/test_q280_subnets6.py` asserted `"add6" not in html` over a whole authenticated page: the body carries the epoch (`data-session-now`) and a
16-hex login label (`data-session-login`), which hold `1064` for 38,622 seconds in 365 days and `add6` in about one run of five thousand. The test below is the audit: no test of the suite asserts a short
digit or hex needle absent from a page without reading it through the helper, except the ones named here with the reason each is not a page.
"""

import pathlib
import re

from tests._page import without_the_clock

BODY = (
    '<body class="has-tabbar" data-session-expires="1797906600" data-session-now="1797906600" '
    'data-session-login="add6add6add6add6" data-session-active="12" hx-headers=\'{"X-CSRFToken": "t"}\'><p>1064 rows</p></body>'
)
TESTS = pathlib.Path(__file__).resolve().parent


class TestTheHelper:
    def test_the_clock_and_the_login_label_are_gone_and_the_page_is_not(self):
        out = without_the_clock(BODY)
        assert "1797906600" not in out and "add6" not in out and "data-session" not in out
        assert "1064 rows" in out and 'hx-headers=\'{"X-CSRFToken": "t"}\'' in out

    def test_bytes_are_read_as_text_is(self):
        assert without_the_clock(BODY.encode()) == without_the_clock(BODY).encode()

    def test_a_body_with_the_login_label_only_loses_it_too(self):
        assert without_the_clock('<body data-session-login="beef0000beef0000">') == "<body>"

    def test_a_needle_that_is_in_the_content_is_still_found(self):
        assert "1064" in without_the_clock(BODY)


#: assertions of a short numeric or hex needle ABSENT from something that is not a rendered page (a log, a stream, a check's detail, an alert body, a JSON document), each read at the audit of Q283
NOT_A_PAGE = {
    ("test_health_center.py", '"4242" not in scoped.detail'),
    ("test_kea_readiness.py", '"8053" not in c.detail'),
    ("test_q171_access.py", '"2" not in json.dumps(data["pool_sizes"])'),
    ("test_q252_a.py", '"1062" not in stream'),
    ("test_q279_b_rows.py", '"8006" not in body'),
    ("test_q279_plugins_dns_sync_pages.py", '"b6" not in data'),
    ("test_investigation_model.py", '"1" not in _stored_servers(world)'),
    ("test_kea_helper_investigation.py", '"2026" not in (host.units'),
    ("test_the_alerts_page_keeps_its_secrets.py", '"5000" not in html.split('),
    ("test_q282_ha6_pure.py", '"7" not in " ".join(caplog.messages)'),
}
NEEDLE = re.compile(r"""b?["']([0-9]{1,6}|[0-9a-f]{1,6}[0-9][0-9a-f]*|add6|move6)["'] not in (\S.*)""")


class TestEveryShortNeedleOverAPageIsReadThroughTheHelper:
    def test_no_test_asserts_one_absent_from_a_whole_page_without_it(self):
        hits = []
        for path in sorted(TESTS.glob("test_*.py")):
            if path.name == pathlib.Path(__file__).name:
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            for number, line in enumerate(lines, 1):
                found = NEEDLE.search(line)
                if not found or any("without_the_clock" in near for near in lines[max(0, number - 4) : number]):
                    continue
                if any(path.name == name and marker in line for name, marker in NOT_A_PAGE):
                    continue
                hits.append(f"{path.name}:{number}: {line.strip()[:110]}")
        assert hits == [], "\n".join(hits)
