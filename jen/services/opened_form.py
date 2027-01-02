"""(Q291, B2-F7, B2-F8) What a form that writes Kea's configuration was opened with, for every form that is drawn from one server and saved to all of them.

The page carries two things: `base_sha_<server id>`, the configuration of each server as it was when the page was opened (a save over another one is refused
by the change set, `jen.routes.subnets._form_base_sha`), and `opened`, the values its fields showed. A field equal to its opened value is no change and is
written to no server: the second server may hold another value there."""

import json

#: a post with no `opened` over servers that differ: nothing is written
OLD_PAGE = "This page was opened before Jen was updated; reload it and try again."


def read(form) -> dict:
    """The object of the hidden `opened` field, {} when the post carries none or it does not read as one. A forged one only decides which fields are NOT written."""
    try:
        data = json.loads(form.get("opened") or "")
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def changed(posted: dict, opened: dict) -> set:
    """The names of `posted` whose value is not the one the page was opened with. Every name when nothing says what that was."""
    return {name for name, value in posted.items() if name not in opened or opened[name] != value}


class Alike:
    """For a post that does not say what its page showed (a page of an earlier Jen, a script). It writes every field, which is right only where the servers hold
    the same in all of them. A change set asks its mutation for each server before it writes the first one, so the mutation asks `differs(cfg)` of each: True for a
    server whose `view(cfg)` (the form's fields, read from its configuration) is not the first one's, and the change set is refused with `OLD_PAGE`.
    A view of None (the server has no such object) is no difference."""

    def __init__(self, view):
        self._view = view
        self._first = None

    def differs(self, cfg) -> bool:
        held = self._view(cfg)
        if held is None:
            return False
        if self._first is None:
            self._first = held
        return held != self._first
