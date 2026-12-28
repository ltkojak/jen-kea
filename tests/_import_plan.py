"""
tests/_import_plan.py
─────────────────────
(Q286) Every form of the import wizard carries the id of the plan it was made from (`plan_id`), and Apply the hash of the preview it showed (`previewed`);
the routes refuse a post without them. The wizard
tests post the steps by URL, so this puts the newest plan's id into a step's post, as the page's hidden field would. The refusal itself is tested in
`tests/test_q286_import_plans.py`.
"""

import re

_STEP = re.compile(r"^/subnets/import-(windows6?|isc6?)/(preview|apply|apply-reservations)$")


def plan_id() -> str:
    """The id of the newest plan, or "" when there is none."""
    from jen.routes import subnets

    return next(reversed(subnets._WIN_IMPORT_PLANS), "")


def previewed(plan: str) -> str:
    """(Q288, LN) The hash the preview page's Confirm button carries for that plan, or "" when it was never previewed."""
    from jen.routes import subnets

    return (subnets._WIN_IMPORT_PLANS.get(plan) or {}).get("previewed", "")


def carrying_plan(client, monkeypatch):
    original = client.post

    def post(url, *args, **kwargs):
        if _STEP.match(str(url)):
            data = {"plan_id": plan_id(), **(kwargs.get("data") or {})}
            if str(url).endswith("/apply"):
                data.setdefault("previewed", previewed(data["plan_id"]))
            kwargs["data"] = data
        return original(url, *args, **kwargs)

    monkeypatch.setattr(client, "post", post)
    return client
