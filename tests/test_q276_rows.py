"""
tests/test_q276_rows.py
───────────────────────
Q276 (lane B): the rows of the pass on v7.3.2 that are words or a source rule. Pure: no database (`py -m pytest --noconftest` runs it).

  TestTheConnectTransportSaysWhatItKnows   BX7, BX13
  TestEveryReplyJenMakesUpSaysSo           BX8
"""

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _text(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


class TestTheConnectTransportSaysWhatItKnows:
    def test_the_openapi_text_says_no_answer_came(self):
        text = _text("jen", "routes", "api_spec.py")
        assert (
            "`connect`: no answer came. A connection that was lost after the request was sent may have reached Kea."
            in text
        )
        assert "it was not sent" not in text

    def test_the_admin_guide_does_not_say_it_was_not_sent(self):
        text = _text("docs", "admin-guide.md")
        assert "it was not sent" not in text
        assert "with `connect` no answer came" in text

    def test_the_troubleshooting_page_does_not_say_more_than_the_code(self):
        text = _text("docs", "troubleshooting.md")
        assert "only when the pair includes the first one" not in text
        assert "Jen does not ask whose partner it is" in text


def _literals_with_result_one(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        keys = {k.value: v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)}
        result = keys.get("result")
        if isinstance(result, ast.Constant) and result.value == 1 and not isinstance(result.value, bool):
            yield node, set(keys)


class TestEveryReplyJenMakesUpSaysSo:
    def test_every_result_1_literal_in_kea_py_carries_transport_or_said_by_jen(self):
        tree = ast.parse(_text("jen", "services", "kea.py"))
        found = list(_literals_with_result_one(tree))
        assert found, "the scan found no reply at all: the test is looking at the wrong thing"
        bare = [node.lineno for node, keys in found if not keys & {"transport", "said_by_jen"}]
        assert bare == [], (
            f"a reply Jen makes up at jen/services/kea.py line(s) {bare} says neither `transport` nor `said_by_jen`: "
            "it would be printed as Kea's own refusal"
        )
