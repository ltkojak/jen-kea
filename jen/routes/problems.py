"""
jen/routes/problems.py
───────────────────────
v5.68.0-beta.5 (Q140) — the Problems inbox: recent DHCP failures by client, each row one click from its investigation.

`GET /problems` lists the open rows of `client_problems` (jen/services/client_problems.py), one entry per client, newest first. Every
row is filtered on the row's own `subnet_id` (`client_problems.scope_clause`): a caller restricted to some subnets sees only rows in
them, and a row with no subnet - the client could not be placed - is for callers who may see every subnet (docs/ARCHITECTURE.md §2).
(Q283) A DHCPv6 client's row is judged on the IPv6 subnets the caller may see (`accessible_subnet6_map`, the rule of Q280), never on an
IPv4 subnet of the same number, and is listed only while IPv6 is on.
`GET /problems/answer?q=` is the lazy "why": the Investigation Overview's one-line answer (Q135) for one client, computed only when a
row is expanded and judged exactly as `/client` judges it - a client the caller cannot place in a subnet they may see gets nothing,
the same as one that does not exist.
"""

import logging
import threading
from urllib.parse import quote

from flask import Blueprint, copy_current_request_context, render_template, request
from flask_login import current_user, login_required

from jen import extensions
from jen.services import client_problems as __cp
from jen.services import client_subject as __subject
from jen.services import kea6 as __kea6
from jen.services.access import accessible_subnet6_map, diagnostic_surface, session_subnets
from jen.services.auth import valid_mac

logger = logging.getLogger(__name__)
bp = Blueprint("problems", __name__)


def _server_choices() -> list[dict]:
    return [
        {"id": s["id"], "name": s.get("name") or s.get("ssh_host") or f"Server {s['id']}"}
        for s in extensions.KEA_SERVERS or []
    ]


def _clock_hover() -> str:
    """The sentence behind the "Last seen" header: whose clock the times are, and how they were converted (v5.68.0-beta.9, Q144)."""
    try:
        notes = __cp.clock_notes()
    except Exception as e:
        logger.warning(f"problems: could not read the clock notes: {type(e).__name__}")
        notes = []
    text = (
        "Times are UTC. A Kea host writes its log in its own local time; Jen converts each time with an offset it reads from the "
        "lease records."
    )
    if notes:
        text += " " + "; ".join(f"{n['name']}: {n['text']}" for n in notes) + "."
    return text


#: (Q285, HD) The Investigate button is decided for at most this many rows, in at most this long, by one worker at a time for the whole process. A row
#: nobody judged keeps the button (`/client` then says what it has). Before this the page asked Kea for every one of up to 500 rows before it drew, and
#: with a Kea that did not answer each row waited out its own timeouts: 10 to 30 s a client, on the page opened when Kea is in trouble.
INVESTIGATE_ROWS = 25
INVESTIGATE_BUDGET_S = 2.0
_investigate_worker = threading.BoundedSemaphore(1)


def _investigate_answers(whos: list[str], accessible_ids) -> dict[str, bool]:
    """(Q285, HD) {who: is Investigate drawn} for the rows that were judged; a row that is absent keeps the button. Bounded three ways: INVESTIGATE_ROWS
    rows, INVESTIGATE_BUDGET_S seconds of the request, and the first lookup that fails or cannot read a store ends the judging (the next row would ask
    the same store). The lookups run in ONE worker thread for the process: while an earlier page's worker still waits on a Kea that does not answer, a
    new page judges nothing and draws at once."""
    todo = list(dict.fromkeys(whos))[:INVESTIGATE_ROWS]
    if not todo or not _investigate_worker.acquire(blocking=False):
        return {}
    out: dict[str, bool] = {}
    stop = threading.Event()
    everything = bool(current_user.all_subnets)

    @copy_current_request_context
    def work():
        try:
            for who in todo:
                if stop.is_set():
                    return
                try:
                    subject = __subject.resolve(who, accessible_ids=accessible_ids, all_subnets=everything)
                    if subject.leases6_not_read:
                        return
                    if not subject.found:
                        out[who] = False
                        continue
                    view = __subject.authorize(subject, rule="per_object", accessible_ids=accessible_ids)
                    out[who] = bool(view.candidates or everything or __subject.names_a_subnet(view))
                except Exception as e:
                    logger.warning(f"problems: could not look up a row's client: {type(e).__name__}")
                    return
        finally:
            _investigate_worker.release()

    try:
        worker = threading.Thread(target=work, name="problems-investigate", daemon=True)
        worker.start()
    except Exception as e:
        # (Q286, KR) no thread, so nothing will run `work` and release the slot: without this no row is judged again until Jen restarts
        _investigate_worker.release()
        logger.warning(f"problems: could not start the lookup of the rows' clients: {type(e).__name__}")
        return {}
    worker.join(INVESTIGATE_BUDGET_S)
    stop.set()
    return dict(out)


def _row_links(c: dict, may_trace: bool, investigate: dict) -> dict:
    """(Q284, T5) Where a row's own buttons go. Trace and Explain answer for a client that never got a lease, by the identifier Kea's log names it by: the
    DUID (or, for a DHCPv6 row about an address alone, the address) and the MAC. Trace is offered to who may open it (an admin with every subnet) and is asked
    of the server whose log named the client; Explain needs the DUID or the MAC. Investigate is offered unless `/client` was asked and has nothing to show
    (`_investigate_answers`: asked for a bounded number of rows, Q285)."""
    sid = next((s for s in c["server_ids"] if s != __cp.DB_SERVER_ID), None)
    at = f"&server={sid}" if sid is not None else ""
    trace = explain = ""
    # (Q285, IN) the row knows the client's subnet (the caller was shown the row because it may see that subnet), and Explain is asked
    # with it: without it the page answered "cannot tell which subnet" for a client the list had just placed.
    placed = c.get("subnet_id") if isinstance(c.get("subnet_id"), int) and c.get("subnet_id") > 0 else None
    if c["family"] == "v6":
        subject = c["duid"] or c["ip"]
        if subject:
            trace = f"/tools/trace?duid={quote(subject, safe='')}{at}"
        if c["duid"]:
            explain = f"/tools/explain?duid={quote(c['duid'], safe='')}" + (f"&subnet6={placed}" if placed else "")
    elif c["mac"] and valid_mac(c["mac"]):
        trace = f"/tools/trace?mac={quote(c['mac'], safe='')}{at}"
        explain = f"/tools/explain?mac={quote(c['mac'], safe='')}" + (f"&subnet={placed}" if placed else "")
    return {
        "trace": trace if may_trace else "",
        "explain": explain,
        "investigate": investigate.get(c["who"], True),
    }


def _future_notes() -> list[dict]:
    try:
        return __cp.future_notes()
    except Exception as e:
        logger.warning(f"problems: could not read the lines left out: {type(e).__name__}")
        return []


@bp.route("/problems")
@login_required
@diagnostic_surface(subject="client")
def problems_page():
    server = request.args.get("server", type=int)
    kind = (request.args.get("kind") or "").strip()
    ipv6 = __kea6.is_ipv6_enabled()
    kinds = __cp.kinds(ipv6)
    if kind not in kinds:
        kind = ""
    scope, params = __cp.scope_clause(
        current_user.all_subnets,
        [] if current_user.all_subnets else current_user.accessible_subnet_ids(extensions.SUBNET_MAP),
        accessible_subnet6_map().keys() if ipv6 else (),
        ipv6,
    )
    where: list[str] = [scope]
    if server is not None:
        where.append("p.server_id=%s")
        params.append(server)
    if kind:
        where.append("p.kind=%s")
        params.append(kind)
    try:
        rows = __cp.fetch_open(where, params, include_earlier=True)
        failed = False
    except Exception as e:
        logger.error(f"problems: could not read the inbox: {type(e).__name__}: {e}")
        rows, failed = [], True
    clients = __cp.group_by_client(rows)
    may_trace = bool(current_user.role in ("superadmin", "admin") and current_user.all_subnets)
    investigate = _investigate_answers([c["who"] for c in clients], session_subnets())
    for c in clients:
        c["links"] = _row_links(c, may_trace, investigate)
    counts: dict[str, int] = {}
    for c in clients:
        # the kind chips count what is open NOW: an earlier host's rows are listed, with their label, and are not counted
        for k in {x["kind"] for x in c["kinds"] if not x.get("earlier")}:
            counts[k] = counts.get(k, 0) + 1
    return render_template(
        "problems.html",
        clients=clients,
        failed=failed,
        counts=counts,
        kind=kind,
        server=server,
        servers=_server_choices(),
        kind_labels=__cp.KIND_LABELS,
        kind_help=__cp.KIND_HELP,
        kinds=kinds,
        ipv6=ipv6,
        server_name=__cp.server_name,
        has_log_source=any(s.get("ssh_host") for s in extensions.KEA_SERVERS or []),
        clock_hover=_clock_hover(),
        future_notes=_future_notes(),
    )


@bp.route("/problems/answer")
@login_required
@diagnostic_surface(subject="client")
def problem_answer():
    q = (request.args.get("q") or "").strip()
    line = ""
    if q:
        from jen.routes.client import _overview_line

        accessible_ids = session_subnets()  # (Q280) the IPv4 ids carrying the account's own IPv6 ids
        subject = __subject.resolve(q, accessible_ids=accessible_ids, all_subnets=current_user.all_subnets)
        if subject.kind in ("mac", "ipv4") and subject.found:
            view = __subject.authorize(subject, rule="per_object", accessible_ids=accessible_ids)
            placed = current_user.all_subnets or __subject.names_a_subnet(view)
            if placed and not view.candidates and view.mac:
                line = _overview_line(view)
    return render_template("_problem_answer.html", line=line, q=q)
