"""User-facing command-line interface.

This module is on the hot path: it must never import ``patchsight.pipeline``,
``patchsight.eval`` or any LLM client. ``tests/test_import_boundary.py`` enforces this.
"""

import io
import sys
from pathlib import Path
from typing import Annotated

import typer

from patchsight import __version__

app = typer.Typer(
    name="patchsight",
    help="Symbol-level vulnerability triage for Python dependencies.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"patchsight {__version__}")
        raise typer.Exit


def _portable_stdout() -> None:
    """Write redirected output as UTF-8 with ``\\n`` line ends: the same bytes on every system.

    On Windows, output to a file or a pipe is otherwise encoded as cp1252, which has no "→",
    so a Markdown report failed part-way, with the exit status that ``--fail-on`` gives a
    CALLED alert; and its lines ended in CRLF, so the Action did not recognise its own report.
    A terminal is left as it is.
    """
    stream = sys.stdout
    if isinstance(stream, io.TextIOWrapper) and not stream.isatty():
        stream.reconfigure(encoding="utf-8", errors="surrogateescape", newline="\n")


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_print_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Symbol-level vulnerability triage for Python dependencies."""
    _portable_stdout()


db_app = typer.Typer(help="Download and inspect the symbol database.", no_args_is_help=True)
app.add_typer(db_app, name="db")


@db_app.command("update")
def db_update() -> None:
    """Download the latest published database if it is newer, verifying its SHA-256."""
    from patchsight.db import DatabaseError
    from patchsight.scan import dbcache

    try:
        status, pointer = dbcache.update()
    except (DatabaseError, OSError) as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=2) from None
    verb = "Downloaded" if status == "updated" else "Already have"
    typer.echo(
        f"{verb} database {pointer.db_version} ({pointer.records:,} records) "
        f"at {dbcache.default_db_path()}"
    )


@db_app.command("info")
def db_info(
    database: Annotated[Path | None, typer.Option("--db", help="Database to describe.")] = None,
) -> None:
    """Show which database a scan would use."""
    from patchsight.db import DatabaseError, SymbolDatabase
    from patchsight.scan import dbcache
    from patchsight.scan.report import stale_warning

    path = database or dbcache.default_db_path()
    try:
        opened = SymbolDatabase(path)
    except DatabaseError as error:
        typer.echo(f"error: {error}; run 'patchsight db update'", err=True)
        raise typer.Exit(code=2) from None
    meta = opened.meta
    opened.close()
    typer.echo(f"{path}")
    for key in ("db_version", "schema_version", "builder", "built_at", "snapshot_sha256"):
        typer.echo(f"  {key}: {meta.get(key, '?')}")
    if warning := stale_warning(meta):
        typer.echo(f"  warning: {warning}")


def _update_before_scan() -> None:
    """``db update`` for ``scan --update-db``. Messages go to stderr, so the report on stdout
    stays parseable. A failed update keeps a database already downloaded: OSV is asked live
    either way, so every alert is still reported, and the report names the database."""
    from patchsight.db import DatabaseError
    from patchsight.scan import dbcache

    try:
        status, pointer = dbcache.update()
    except (DatabaseError, OSError) as error:
        if not dbcache.default_db_path().exists():
            typer.echo(f"error: {error}", err=True)
            raise typer.Exit(code=2) from None
        typer.echo(
            f"warning: could not update the database ({error}); scanning with the one "
            "already downloaded",
            err=True,
        )
        return
    if status == "updated":
        typer.echo(
            f"Downloaded database {pointer.db_version} ({pointer.records:,} records)", err=True
        )


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Project directory to scan.")] = Path(),
    lockfile_option: Annotated[
        Path | None,
        typer.Option(
            "--lockfile",
            "--requirements",
            help="requirements.txt, uv.lock, poetry.lock, pylock.toml, pdm.lock or "
            "Pipfile.lock, also a named pylock.<name>.toml (default: the first found, in that "
            "order).",
        ),
    ] = None,
    database: Annotated[
        Path | None,
        typer.Option("--db", help="Symbol database (default: the one 'db update' downloaded)."),
    ] = None,
    output: Annotated[
        str,
        typer.Option(
            "--format",
            help="text, json, sarif (for code scanning) or markdown (for a pull-request "
            "comment or a job summary).",
        ),
    ] = "text",
    fail_on: Annotated[
        str, typer.Option(help="Exit 1 when an alert is: called, unknown (or called), or never.")
    ] = "never",
    update_db: Annotated[
        bool,
        typer.Option(
            "--update-db",
            help="First download the latest database if it is newer, as 'db update' does. "
            "If that fails, scan with the one already downloaded.",
        ),
    ] = False,
) -> None:
    """Label every dependency alert as called, imported but not called, not imported, or unknown."""
    from patchsight.db import DatabaseError
    from patchsight.scan.dbcache import default_db_path
    from patchsight.scan.lockfiles import DISCOVERY_ORDER, find
    from patchsight.scan.osv_client import OsvError
    from patchsight.scan.report import render_json, render_text
    from patchsight.scan.run import run_scan

    lockfile = lockfile_option or find(path)
    if lockfile is None or not lockfile.is_file():
        looked = lockfile if lockfile is not None else f"{path} ({', '.join(DISCOVERY_ORDER)})"
        typer.echo(f"error: no lockfile at {looked}; pass --lockfile", err=True)
        raise typer.Exit(code=2)
    if update_db:
        if database is not None:
            typer.echo("error: --update-db updates the downloaded database, not --db", err=True)
            raise typer.Exit(code=2)
        _update_before_scan()
    try:
        result = run_scan(path, lockfile, database or default_db_path())
    except DatabaseError as error:
        typer.echo(f"error: {error}; run 'patchsight db update' or pass --db", err=True)
        raise typer.Exit(code=2) from None
    except (OsvError, ValueError) as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=2) from None
    alerts, dependencies, meta, upgrades = result
    shown = lockfile.as_posix()
    if output == "json":
        typer.echo(render_json(alerts, dependencies, shown, meta, upgrades))
    elif output == "sarif":
        import os

        from patchsight.scan.sarif import render_sarif

        # Code locations are relative to the scanned directory; SARIF wants them relative to
        # where the scan runs (the repository root, in CI), with ``/`` on every system.
        root = (path if path.is_dir() else path.parent).resolve()
        try:
            base = Path(os.path.relpath(root, Path.cwd().resolve())).as_posix()
        except ValueError:  # Windows: another drive, so no relative path exists
            base = root.as_posix()
        typer.echo(render_sarif(alerts, dependencies, shown, meta, base))
    elif output == "markdown":
        from patchsight.scan.report import render_markdown

        typer.echo(render_markdown(alerts, dependencies, shown, meta, upgrades=upgrades))
    else:
        typer.echo(render_text(alerts, dependencies, shown, meta, upgrades=upgrades))
    failing = {"called": {"CALLED"}, "unknown": {"CALLED", "UNKNOWN"}}.get(fail_on, set())
    if any(a.verdict in failing for a in alerts):
        raise typer.Exit(code=1)


@app.command()
def explain(
    identifier: Annotated[str, typer.Argument(help="Advisory ID: GHSA, PYSEC or CVE.")],
    database: Annotated[
        Path | None,
        typer.Option("--db", help="Symbol database (default: the one 'db update' downloaded)."),
    ] = None,
    output: Annotated[str, typer.Option("--format", help="text or json.")] = "text",
) -> None:
    """Show why the database lists the symbols it does for an advisory, with evidence."""
    from patchsight.db import DatabaseError, SymbolDatabase
    from patchsight.scan import explain as explaining
    from patchsight.scan.dbcache import default_db_path

    try:
        opened = SymbolDatabase(database or default_db_path())
    except DatabaseError as error:
        typer.echo(f"error: {error}; run 'patchsight db update' or pass --db", err=True)
        raise typer.Exit(code=2) from None
    try:
        vulnerability, identifiers, records = explaining.lookup(opened, identifier)
        status = opened.build_status(vulnerability)
        callers = explaining.callers_of(opened, records)
        facts = opened.facts_for(vulnerability)
        meta = opened.meta
    finally:
        opened.close()
    canonical = explaining.normalise_identifier(identifier)
    render = explaining.render_json if output == "json" else explaining.render_text
    typer.echo(render(canonical, vulnerability, identifiers, records, meta, status, callers, facts))
    if not records:
        raise typer.Exit(code=1)


@app.command()
def report(
    identifier: Annotated[str, typer.Argument(help="Advisory ID: GHSA, PYSEC or CVE.")],
    database: Annotated[
        Path | None,
        typer.Option("--db", help="Symbol database (default: the one 'db update' downloaded)."),
    ] = None,
    open_browser: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the draft issue in a browser.")
    ] = True,
) -> None:
    """Draft a GitHub issue saying an advisory's symbol data is wrong. Nothing is sent: the
    browser opens a pre-filled form you review, complete and submit."""
    import webbrowser

    from patchsight.db import DatabaseError, SymbolDatabase
    from patchsight.scan import explain as explaining
    from patchsight.scan.dbcache import default_db_path
    from patchsight.scan.feedback import issue_url

    try:
        opened = SymbolDatabase(database or default_db_path())
    except DatabaseError as error:
        typer.echo(f"error: {error}; run 'patchsight db update' or pass --db", err=True)
        raise typer.Exit(code=2) from None
    try:
        vulnerability, identifiers, records = explaining.lookup(opened, identifier)
        status = opened.build_status(vulnerability)
        callers = explaining.callers_of(opened, records)
        facts = opened.facts_for(vulnerability)
        meta = opened.meta
    finally:
        opened.close()
    canonical = explaining.normalise_identifier(identifier)
    text = explaining.render_text(
        canonical, vulnerability, identifiers, records, meta, status, callers, facts
    )
    url = issue_url(canonical, text)
    typer.echo(f"Draft issue for {canonical} (review it before submitting):\n{url}")
    if open_browser:
        webbrowser.open(url)


@app.command()
def vex(
    path: Annotated[Path, typer.Argument(help="Project directory to scan.")] = Path(),
    approvals_file: Annotated[
        Path,
        typer.Option(
            "--approvals",
            help="TOML file of the statements a person approved (ADR 0019). Required: nothing "
            "is written without it.",
        ),
    ] = Path("patchsight-vex.toml"),
    lockfile_option: Annotated[
        Path | None,
        typer.Option(
            "--lockfile",
            help="requirements.txt, uv.lock, poetry.lock, pylock.toml, pdm.lock or Pipfile.lock.",
        ),
    ] = None,
    database: Annotated[
        Path | None,
        typer.Option("--db", help="Symbol database (default: the one 'db update' downloaded)."),
    ] = None,
    out: Annotated[
        Path | None, typer.Option(help="Write the document here instead of to stdout.")
    ] = None,
    timestamp: Annotated[
        str | None,
        typer.Option(
            help="The document's issue time, ISO 8601 (default: now). Fix it to get "
            "the same document twice."
        ),
    ] = None,
) -> None:
    """Write OpenVEX for the statements a person approved, after checking each against a scan.

    Every statement must match an alert of the scan (vulnerability, package and version), and
    "not_affected" is refused for an alert the scan marks CALLED. Any problem, and nothing is
    written."""
    from datetime import UTC, datetime

    from patchsight import vex as vexing
    from patchsight.db import DatabaseError
    from patchsight.scan.dbcache import default_db_path
    from patchsight.scan.lockfiles import DISCOVERY_ORDER, find
    from patchsight.scan.osv_client import OsvError
    from patchsight.scan.run import run_scan

    try:
        approvals = vexing.load_approvals(approvals_file)
        issued = datetime.fromisoformat(timestamp) if timestamp else datetime.now(UTC)
    except (vexing.ApprovalsError, ValueError) as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=2) from None
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=UTC)
    lockfile = lockfile_option or find(path)
    if lockfile is None or not lockfile.is_file():
        looked = lockfile if lockfile is not None else f"{path} ({', '.join(DISCOVERY_ORDER)})"
        typer.echo(f"error: no lockfile at {looked}; pass --lockfile", err=True)
        raise typer.Exit(code=2)
    try:
        alerts, _, meta, _ = run_scan(path, lockfile, database or default_db_path())
    except DatabaseError as error:
        typer.echo(f"error: {error}; run 'patchsight db update' or pass --db", err=True)
        raise typer.Exit(code=2) from None
    except (OsvError, ValueError) as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=2) from None
    from patchsight.db import SymbolDatabase

    # The database knows every ID of a vulnerability, its CVE included; the scan's alert has
    # only the ones OSV returned for the lockfile.
    try:
        opened = SymbolDatabase(database or default_db_path())
    except DatabaseError as error:
        typer.echo(f"error: {error}; run 'patchsight db update' or pass --db", err=True)
        raise typer.Exit(code=2) from None

    def aliases_of(advisory: str) -> list[str]:
        vulnerability = opened.vulnerability_for(advisory)
        return opened.identifiers_for(vulnerability) if vulnerability else []

    try:
        document = vexing.build(
            approvals, alerts, meta.get("db_version", "?"), __version__, issued, aliases_of
        )
    except vexing.ApprovalsError as error:
        typer.echo(f"error: no document written:\n{error}", err=True)
        raise typer.Exit(code=2) from None
    finally:
        opened.close()
    text = vexing.render(document)
    if out is None:
        typer.echo(text, nl=False)
    else:
        out.write_text(text, encoding="utf-8")
        count = len(approvals.statement)
        typer.echo(f"{out}: {count} approved statement{'' if count == 1 else 's'}")
