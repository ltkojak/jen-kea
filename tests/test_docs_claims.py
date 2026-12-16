"""
tests/test_docs_claims.py
──────────────────────────
v5.67.0-beta.10 (Q122) — statements the code contradicted, each held by a check that reads the code, so the
next one that drifts fails here instead of staying wrong. Every claim below was found false by the 2026-10-02
audit: a "6 alert types" with 21 defined, "fuller answers with lease_cmds" when no lease4-* command is sent
anywhere, "nothing runs on your Kea servers" beside a paragraph describing the helper that does, an about page
that understated the helper's operations, templates printing a literal /opt/jen, an installer that wrote a
config key the app never read, an image without the directory its own download route serves from, and two
documents describing the same third-party product in different words.

Pure — no DB: `py -m pytest --noconftest tests/test_docs_claims.py`.
"""

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _dict_keys(rel: str, name: str) -> list[str]:
    """The string keys of a module-level `name = {...}` — by AST, so nothing needs importing."""
    tree = ast.parse(_read(rel))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return [k.value for k in node.value.keys if isinstance(k, ast.Constant)]
    raise AssertionError(f"{rel} defines no module-level {name}")


class TestTheAlertTypeCount:
    def test_the_readme_and_the_features_page_state_the_real_number(self):
        n = len(_dict_keys("jen/services/alerts.py", "ALERT_TYPE_LABELS"))
        assert n >= 20
        assert f"{n} alert types" in _read("README.md")
        assert f"{n} alert types" in _read("docs/features.md")

    def test_the_old_number_is_gone(self):
        assert "6 alert types" not in _read("README.md")


class TestHooksTheCodeActuallyNeeds:
    def test_a_lease_command_is_sent_by_the_api_engine_only_so_no_page_claims_lease_cmds_is_needed(self):
        """(Q265) Through 7.3.0-beta.1 no lease command was sent anywhere. One module sends them now, and only on an install told by hand that its
        leases are not in Kea's database (`[kea_db] leases = no`): an install the installer or the wizard made never reaches it, so the wizard,
        Health and the README still claim no dependency on `lease_cmds`. They are revisited together in the step that lets an install be set up
        to read its leases from Kea. (Q276) A second module sends the IPv6 ones (`lease6-*`, to kea-dhcp6), on an install with no database for
        IPv6 leases: the IPv6 Leases page itself names the missing hook (`api_engine6.NO_HOOK`), and the Health row and the wizard's claim for
        kea-dhcp6's hooks belong to the step of 7.4.0 that gives kea-dhcp6 its Health rows."""
        sent = set()
        for path in sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if re.search(r"""["']lease[46]-[a-z-]+["']""", text):
                sent.add(path.relative_to(ROOT).as_posix())
        # (Q276) and `api_engine6.py`: kea-dhcp6's own leases are read through it, on an install with no IPv6 database. Whether the wizard and Health
        # then name `lease_cmds` for kea-dhcp6 is the plan's Q-d (`required_hooks()` for kea-dhcp6), so the claims below stand until it.
        assert sent == {"jen/services/kea_store/api_engine.py", "jen/services/kea_store/api_engine6.py"}, (
            f"a lease4-*/lease6-* command is sent from somewhere new ({sorted(sent)}): setup_wizard.HOOK_LOSS, "
            "health._REQUIRED_HOOKS and the README row must be revisited together"
        )

    def test_the_wizard_and_health_do_not_claim_a_dependency_that_is_not_there(self):
        assert "lease_cmds" not in _dict_keys("jen/services/setup_wizard.py", "HOOK_LOSS")
        assert "libdhcp_lease_cmds.so" not in _dict_keys("jen/services/health.py", "_REQUIRED_HOOKS")

    def test_the_readme_does_not_promise_fuller_answers_from_lease_cmds(self):
        assert "lease_cmds" not in _read("README.md")


class TestTheHelpersOperationsAreAllNamedOnTheAboutPage:
    # one phrase per op, as docs/about.md words it. A new op in jen-kea-helper fails this until the page names it.
    PHRASES = {
        "version": "report its version",
        "read-config": "read, test and\n  apply a Kea config",
        "test-config": "read, test and\n  apply a Kea config",
        "apply-config": "read, test and\n  apply a Kea config",
        "remove-config": "remove a config file Jen itself just created",
        "service": "control the Kea service",
        "tail-log": "tail a Kea log",
        "install-package": "install\n  the Kea packages",
        "install-tls": "a TLS certificate",
        "update": "update itself",
        "investigation-arm": "arm, disarm and\n  report a self-restore of the log level",
        "investigation-disarm": "arm, disarm and\n  report a self-restore of the log level",
        "investigation-status": "arm, disarm and\n  report a self-restore of the log level",
        "investigation-timer": "arm, disarm and\n  report a self-restore of the log level",
        "config-write-check": "check, grant and withdraw the daemon's right to write its own config file",
        "allow-config-write": "check, grant and withdraw the daemon's right to write its own config file",
        "deny-config-write": "check, grant and withdraw the daemon's right to write its own config file",
        "config-loaded": "read when a config file was written beside when the daemon last loaded one",
    }

    def test_the_phrase_table_covers_exactly_the_helpers_ops(self):
        assert sorted(self.PHRASES) == sorted(_dict_keys("jen-kea-helper", "_OPS"))

    def test_the_about_page_says_every_one(self):
        about = _read("docs/about.md").replace("\r\n", "\n")
        missing = sorted({op for op, phrase in self.PHRASES.items() if phrase not in about})
        assert not missing, f"docs/about.md does not describe the helper's {missing}"

    def test_the_readme_does_not_say_nothing_runs_on_a_kea_server(self):
        assert "nothing runs on your Kea servers" not in _read("README.md")


class TestNoTemplatePrintsAFixedPath:
    def test_no_template_prints_a_literal_install_directory(self):
        offenders = []
        for path in sorted((ROOT / "templates").glob("*.html")):
            for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"/(opt|etc|var/lib)/jen", line):
                    offenders.append(f"{path.name}:{n}")
        assert not offenders, (
            f"a page prints a path that is wrong on a relocated install: {offenders} — use jen_layout.* "
            "(jen/extensions.py layout())"
        )

    def test_the_five_pages_the_audit_named_use_the_layout(self):
        for name in ("settings_system.html", "database.html", "plugins.html", "base.html", "about.html"):
            assert "jen_layout." in _read(f"templates/{name}"), f"{name} no longer uses the layout"

    def test_database_backups_are_not_said_to_be_under_the_app_directory(self):
        assert "/opt/jen/backups" not in _read("templates/database.html")

    def test_the_layout_is_in_every_templates_context(self):
        assert '"jen_layout": extensions.layout()' in _read("jen/__init__.py")


class TestTheInstallersDdnsKeyIsTheOneTheAppReads:
    def test_both_writers_use_dns_provider(self):
        for rel in ("install.sh", "run.py"):
            text = _read(rel)
            assert re.search(r"^dns_provider\s*=", text, re.M), f"{rel} no longer writes [ddns] dns_provider"
            assert not re.search(r"^provider\s*=", text, re.M), f"{rel} writes the key nothing reads"

    def test_the_app_reads_that_key(self):
        assert '"dns_provider"' in _read("jen/routes/ddns.py")


class TestTheImageShipsWhatItsRoutesServe:
    def test_the_dockerfile_copies_contrib_for_the_grafana_download(self):
        assert re.search(r"^COPY\s+contrib/\s+/opt/jen/contrib/", _read("Dockerfile"), re.M)
        assert '"contrib", "grafana", "jen-kea.json"' in _read("jen/routes/settings/__init__.py")
        assert (ROOT / "contrib" / "grafana" / "jen-kea.json").is_file()

    def test_the_contributor_notes_say_where_config_is_read_with_jen_root_set(self):
        for rel in ("CONTRIBUTING.md", "CLAUDE.md"):
            assert "$JEN_ROOT/etc" in _read(rel), rel


class TestStorkIsDescribedOnceAndWithItsSources:
    SOURCES = (
        "https://www.isc.org/stork/",
        "https://stork.readthedocs.io/en/latest/overview.html",
        "https://stork.readthedocs.io/en/latest/usage.html",
        "https://stork.readthedocs.io/en/latest/dhcp.html",
        "https://stork.readthedocs.io/en/latest/install.html",
    )

    def test_both_pages_cite_every_page_the_comparison_rests_on(self):
        for rel in ("README.md", "docs/about.md"):
            text = _read(rel)
            for url in self.SOURCES:
                assert url in text, f"{rel} does not cite {url}"

    def test_the_two_descriptions_agree(self):
        readme, about = _read("README.md"), _read("docs/about.md").replace("\r\n", "\n").replace("\n", " ")
        readme = readme.replace("\r\n", "\n").replace("\n", " ")
        for text in (readme, about):
            assert "graphical monitoring and management tool for Kea and BIND 9" in re.sub(r"\s+", " ", text)
            assert "official monitoring" not in text

    def test_statements_ISC_does_not_make_are_not_made_for_it(self):
        for rel in ("README.md", "docs/about.md", "docs/faq.md", "templates/about.html"):
            text = _read(rel)
            for claim in (
                "added more recently",
                "early stage",
                "Built to centralize",
                "built to centralize",
                "large enterprise and ISP",
                "overly complex",
                "practical alternative to ISC Stork",
            ):
                assert claim not in text, f"{rel} still says {claim!r}, which no ISC page does"


class TestTheGuideSaysWhoWritesDns:
    """v5.69.0-beta.7 (Q176): the guide said "Jen itself pushes hostname records to an external DNS server's REST API" - false (Jen only ever looked names up). Names are written on the Kea
    host by D2 or by a run_script hook of the operator's own; the guide says so, and walks the move from the hook to D2."""

    def _ddns_section(self):
        text = _read("docs/admin-guide.md")
        start = text.index("\n## DDNS\n")
        return text[start : text.index("\n## ", start + 5)]

    def test_the_ddns_section_says_jen_writes_nothing_and_never_that_it_pushes(self):
        section = self._ddns_section()
        assert "Jen writes nothing" in section
        assert "Jen itself pushes" not in _read("docs/admin-guide.md")
        assert "libdhcp_run_script.so" in section and "Local DNS Sync" in section

    def test_the_move_from_a_hook_script_is_a_subsection_with_the_conflict_mode(self):
        section = self._ddns_section()
        assert "### Moving from a hook script to D2" in section
        move = section[section.index("### Moving from a hook script to D2") :]
        move = move[: move.index("\n### ", 10)]
        assert "no-check-with-dhcid" in move and "ddns-update-on-renew" in move
        assert "hooks-libraries" in move and "kea-dhcp4 -t" in move and "log_path" in move

    def test_the_log_table_row_is_not_a_technitium_script(self):
        text = _read("docs/troubleshooting.md")
        assert "kea-ddns-technitium.log" not in text
        assert "run_script" in text

    def test_the_provider_section_is_titled_for_lookups_and_the_default_is_none(self):
        section = self._ddns_section()
        assert "### DNS provider (lookups)" in section and "(the default)" in section
        assert "Settings → Alerts & Integrations → DDNS" not in _read("docs/admin-guide.md")


class TestTheReadmeNumbersAreReal:
    """Q209 (docs only): every number in the README's `## Why Jen` is read from the thing it counts, so the first screen
    cannot overstate Jen. The manufacturer count is the fingerprint database's, the Kea versions are the weekly compat run's
    matrix, the databases are the ones tests.yml starts, and the test count is a FLOOR (it moves every commit): the
    sentence says "more than N tests" and the collected count must exceed N."""

    def _why(self) -> str:
        text = _read("README.md").replace("\r\n", "\n")
        start = text.index("## Why Jen\n")
        section = text[start : text.index("\n## ", start + 5)]
        return re.sub(r"\s+", " ", section.split("![", 1)[0])

    def test_the_manufacturer_count_is_the_fingerprint_databases(self):
        import json

        count = len(json.loads(_read("jen/services/oui_db.json")))
        # the database is keyed by OUI prefix (44 distinct labels sit on them), so the count is of PREFIXES, and says so
        assert f"{count:,} manufacturer prefixes" in self._why()
        assert "manufacturers" not in self._why()

    def test_the_kea_versions_are_the_compat_matrixs(self):
        matrix = {
            f"{m.group(1)}.{m.group(2)}"
            for m in re.finditer(r"- kea: (\d+)\.(\d+)\.\d+", _read(".github/workflows/kea-compat.yml"))
        }
        assert len(matrix) >= 2, matrix
        named = re.search(r"real Kea ((?:\d+\.\d+(?:, | and )?)+)", self._why())
        assert named, "## Why Jen no longer says which real Kea versions CI runs against"
        assert set(re.findall(r"\d+\.\d+", named.group(1))) == matrix

    def test_the_databases_are_the_ones_the_workflow_starts(self):
        # `image: mariadb:10.11` (a service) and `db-image: mysql:8.0` (the pytest matrix) both end in "image: <name>:"
        started = set(re.findall(r"image:\s*(mariadb|mysql):", _read(".github/workflows/tests.yml")))
        assert started == {"mariadb", "mysql"}, started
        named = {name.lower() for name in re.findall(r"MariaDB|MySQL", self._why())}
        assert named == started, (named, started)

    def test_the_test_count_is_a_floor_the_collected_count_exceeds(self):
        import subprocess  # nosec B404 - the one pytest this interpreter is running, list args
        import sys

        why = self._why()
        floor = re.search(r"more than ([\d,]+) tests", why)
        assert floor, "## Why Jen states the test count as a floor: 'more than N tests'"
        for exact in re.finditer(r"(?<![\d,])\d[\d,]* tests", why):
            assert why[: exact.start()].endswith("more than "), "an exact test count is stale by the next commit"
        stated = int(floor.group(1).replace(",", ""))
        out = subprocess.run(  # nosec B603 - fixed argv, no shell
            [
                sys.executable,
                "-m",
                "pytest",
                "--collect-only",
                "-q",
                "-o",
                "addopts=",
                "-p",
                "no:cacheprovider",
                "tests",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        ).stdout
        m = re.search(r"(\d+) tests? collected", out)
        assert m, out[-500:]
        assert int(m.group(1)) > stated, f"the README says more than {stated:,} tests; pytest collects {m.group(1)}"
