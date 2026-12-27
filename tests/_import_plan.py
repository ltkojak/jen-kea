"""
tests/_import_plan.py
─────────────────────
(Q286) Every form of the import wizard carries the id of the plan it was made from (`plan_id`); the routes refuse a post without it. The wizard
tests post the steps by URL, so this puts the newest plan's id into a step's post, as the page's hidden field would. The refusal itself is tested in
`tests/test_q286_import_plans.py`.
"""

import re

_STEP = re.compile(r"^/subnets/import-(windows6?|isc6?)/(preview|apply|apply-reservations)$")


def plan_id() -> str:
    """The id of the newest plan, or "" when there is none."""
    from jen.routes import subnets

    return next(reversed(subnets._WIN_IMPORT_PLANS), "")


def carrying_plan(client, monkeypatch):
    original = client.post

    def post(url, *args, **kwargs):
        if _STEP.match(str(url)):
            kwargs["data"] = {"plan_id": plan_id(), **(kwargs.get("data") or {})}
        return original(url, *args, **kwargs)

    monkeypatch.setattr(client, "post", post)
    return client
